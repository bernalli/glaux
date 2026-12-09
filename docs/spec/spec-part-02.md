# glaux Specification — Part 2: Account Model and Post-Quantum Reserve

> Normative cross-references to other parts of this specification point to [Part 1](spec-part-01.md), [Part 3](spec-part-03.md), and [Part 4](spec-part-04.md).

## 5 Account model

### 5.1 Components and addresses

| Contract | Role | Deployment | Notes |
|---|---|---|---|
| `GlauxAccount` | Single immutable implementation reached via `DELEGATECALL` | `CREATE2` via the deterministic deployment factory at `NICK`, published fixed salt | Constructor takes deterministic addresses only: `P256_SOFT`, `COLD`, `CHECKS`; requires `P256_SOFT_HASH`, `COLD_HASH`, and `CHECKS_HASH`. Constant `ENTRYPOINT`. |
| `GlauxChecks` | Pure verification functions of the immutable core | `CREATE2` via the deterministic deployment factory at `NICK`, fixed salt | Pure stateless verifier and calldata parser ([§5.6](#56-compact-calldata-format)). Constructor requires `P256_SOFT_HASH` and `SLH_VERIFIER_HASH` (which also implies an SLH verifier address distinct from `P256_SOFT`). |
| `GlauxCold` | Cold-path bodies of the immutable core, executed via `DELEGATECALL` | `CREATE2` via the deterministic deployment factory at `NICK`, fixed salt | Executes rare operations ([§5.1](#51-components-and-addresses)). Constructor requires `P256_SOFT_HASH` and `CHECKS_HASH`. |
| `GlauxEntry` | Atomic account creation inside the first operation; ERC-4337 and ERC-6492 factory | `CREATE2` via the deterministic deployment factory at `NICK` | Stateless, permissionless ([§5.8](#58-atomic-creation-with-full-proofs)). |
| Clone (the account) | Immediate-return EIP-1167 minimal proxy, 52 B | `CREATE2` via the deterministic deployment factory at `NICK`, salt = `c` | Minimal proxy creation bytecode targeting `GlauxAccount`. |
| `P256SoftVerifier` | Software P-256 verifier where precompile `0x100` is absent | `CREATE2` via the deterministic deployment factory at `NICK` | Vendored Daimo verifier (MIT); matches the 160 B input format of RIP-7212. |
| `GlauxSlhVerifier` | Pure SLH-DSA-SHA2-128s (FIPS 205), empty context on all glaux paths | `CREATE2` via the deterministic deployment factory at `NICK` | Reference pure verifier implementation (unqualified reference benchmark, not production-qualified code). `verifyPure` observed in corpus benchmarks at 812,127–822,187 gas (sample 817,132 gas); this is not a full transaction cost. Before any use beyond the reference probe, formal cryptographic qualification, branch profiling, full transaction cost measurement, and comparison with Safe are required (NIST FIPS 205 ACVP `sigVer` vectors are verified on the integrated `v0.3.0` build). Required tests in [§11.2](spec-part-04.md#112-signature-validators), [§11.3-bis](spec-part-04.md#113-bis-reserve-and-wrapper-qualification), and [§11.5](spec-part-04.md#115-gas). |

Deployment and build rules:

- `INIT_HASH = keccak256(cloneInitCode(GlauxAccount))`. The account address is `address(keccak256(0xff || NICK || c || INIT_HASH)[12:])`.
- Compiler settings: `solc =0.8.28`, optimizer enabled with `runs = 10000`, `bytecode_hash = "none"`, `evm_version = "prague"`, legacy pipeline (`via-IR` is optional for `src/` under [§4.5](spec-part-01.md#45-cost-optimisations-considered); the vendored `P256SoftVerifier` uses `solc 0.8.21` with `viaIR = true`). Because these settings enter the deployed bytecode and deterministic addresses, they MUST NOT change without an explicit release decision.
- Every component MUST have reproducible bytecode built solely from its source; a CI codehash lock MUST fail if any component codehash changes without an explicit lock update.
- No component contains any administration function, owner, or global kill switch.

#### GlauxChecks, pure verification part of the immutable core

Below, "account" denotes the clone frame running immutable core code: `GlauxAccount` (`I`), or `GlauxCold` (`R`), which `I` reaches via `DELEGATECALL`. `C` denotes `GlauxChecks`. The immutable core consists of `GlauxAccount`, `GlauxCold`, and `GlauxChecks`. Upgrade modules `A` and `B` ([§8](spec-part-03.md#8-code-upgrades)) are replaceable and do not choose `C` or `R`. Where a rule refers to "the account", it binds whichever runtime executes that step.

Roles (MUST):

- `C` computes predicates only: calldata grammar, digests, openings, quorums, and signature checks for the ports listed in [§5.6](#56-compact-calldata-format).
- The account reads state, enforces state guards, chooses the execution frame, writes storage, emits events, and executes `CALL` and `DELEGATECALL`. Only `I` executes `CALL` and `DELEGATECALL`; `R` reads, recomputes, writes storage, and emits events.
- No account entry point accepts a verdict, status code, or pointer from a client.
- `C` is never the sole authority for any value written to storage or emitted by the account: the account MUST recompute the value from the calldata bytes it read and compare it against `C`'s response, reverting with `BadState()` on any mismatch ([§5.6](#56-compact-calldata-format), custody rule). Recomputation and comparison run in the runtime that received `C`'s response before any state effect: in `R` for ports 1, 2, and 4–10, and in `I` for port 3 (`checkPqSpend`).

Purity of `C` (MUST):

- Deployed runtime code of `C` has no proxy, initializer, administrator, storage, or events.
- Excluding data sections and `PUSH` immediates, `C`'s runtime bytecode MUST NOT contain `SLOAD`, `SSTORE`, `TLOAD`, `TSTORE`, `LOG0`–`LOG4`, `CREATE`, `CREATE2`, `SELFDESTRUCT`, `CALL`, `CALLCODE`, `DELEGATECALL`, `ADDRESS`, `BALANCE`, `SELFBALANCE`, or `ORIGIN`.
- Every port and the constructor reject nonzero `callvalue`. Any force-sent balance remains inert because `C` has no value-transferring paths.
- `C`'s only outbound calls are `STATICCALL` to a closed list: the SLH verifier `V` (`GlauxSlhVerifier`), the software P-256 verifier `F` (`P256_SOFT`), both stored as immutables in `C`, and precompiles `0x01`, `0x02`, and `0x100`. No target address is taken from a request.
- `C` makes no callbacks to the account. `C` reads `CALLER`, `CHAINID`, and `TIMESTAMP` from its own execution context, which reflect the account's transaction context.

Account identity inside `C` (MUST):

- Inside `C`, `address(this)` is `C`, so `C` MUST NEVER use `address(this)` for account identity. The account is `CALLER`.
- Because `STATICCALL` originates from the clone frame (whether executed by `R` or `I`), `CALLER` inside `C` is always the clone address.
- `wrap_A`, `vote_A`, and the EIP-712 domain for `kind = 4` use `CALLER` as the account address. State, anchor, `INIT_HASH`, and module word arrive from the account in the request ([§5.6](#56-compact-calldata-format)).
- The closed list of library functions that read `address(this)` is: `GlauxDigest.wrap` (and the family digests built on top of it) and `GlauxDigest.domainSeparator` (hence every `kind = 4` typed-data digest `eip712_A` of [§5.7](#57-signature-domains) and `GlauxVerify.verify` for `kind = 4`). For `C`, explicit-address variants exist (`wrapFor`, `domainSeparatorFor` and the `kind = 4` typed-data digest built on it, `verifyFor`), each computing the exact same formula with the account address in place of `address(this)`; `GlauxCommit.checkCommitment` and `GlauxCommit.checkCommitmentFor` are `pure` and check `ROTATED` and the high 192 commitment bits without reading `address(this)` ([§5.4](#54-state-word)). Hot-path functions in `GlauxAccount` retain their original signatures with no extra parameters.
- Anyone may call `C` directly; doing so computes predicates for the caller's own address with no effect on any account.

Addresses (MUST):

Let `K` be `keccak256` and `D(s, x)` be the last 20 bytes of `K(0xff || NICK || s || K(x))`, where `NICK` is 20 B and `s` is 32 B. Let `V` be the address of `GlauxSlhVerifier`, `F` that of `P256SoftVerifier`, and `BH`, `BR`, `BI` the reproducible creation bytecodes (before constructor arguments) of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` respectively. In order:

- `P256_SOFT_HASH = K(runtime of F)`: a single source constant, compile-time literal in `BH`, `BR`, and `BI`. `F` has no immutables, so its runtime, and therefore this hash, does not depend on any address.
- `SLH_VERIFIER_HASH = K(runtime of V)`: a single source constant, compile-time literal in `BH`. `V` has no immutables, so its runtime, and therefore this hash, does not depend on any address.
- `sH = K(ASCII("glaux.immutable.checks.v1"))`; `C = D(sH, BH || abi.encode(F, V))`.
- `CHECKS_HASH = K(runtime of C with F and V embedded)`: compile-time literal in both `BR` and `BI`, fixed before compiling them.
- `sR = K(ASCII("glaux.immutable.cold.v1"))`; `R = D(sR, BR || abi.encode(F, C))`.
- `COLD_HASH = K(runtime of R with F, C, and R's own address embedded)`: compile-time literal in `BI`, fixed before compiling `BI`.
- `sI` is the published fixed salt of the implementation; `I = D(sI, BI || abi.encode(F, R, C))`. `BI` embeds both literals: `COLD_HASH` and the same `CHECKS_HASH` as `BR`.
- `INIT_HASH = K(cloneInitCode(I))`; `account = D(c, cloneInitCode(I))`.

> **Note (non-normative).** Pre-canonical testnet-qualification builds use a separate candidate salt namespace, `keccak256("glaux/deploy/v1/" || role)` for each role (`F`, `V`, `C`, `R`, `I`, and `E` for `GlauxEntry`), and record `canonical: false` in their manifest. Candidate addresses and pins carry no canonical status. The normative `glaux.immutable.*.v1` salts above are reserved strictly for the post-audit canonical deployment ceremony.

`GlauxAccount` has no `SLH_VERIFIER` immutable: the single SLH driver of the immutable core resides in `C` ([§6.2](#62-reserve-vector-and-epoch)).

The constructor of `GlauxChecks` takes `F` and `V`. It requires `EXTCODEHASH(F) == P256_SOFT_HASH` (`p256Soft.codehash == P256_SOFT_HASH`) and `EXTCODEHASH(V) == SLH_VERIFIER_HASH` (`slhVerifier.codehash == SLH_VERIFIER_HASH`), reverting with `BadState()` if either fails; it then sets immutables `P256_SOFT = F` and `SLH_VERIFIER = V`. Because the two runtime hashes differ, the two checks also imply `V != F`; because that inequality is fixed at construction, the SLH driver ([§6.2](#62-reserve-vector-and-epoch)) does not repeat that comparison on each call.

The constructor of `GlauxCold` takes `F` and `C`. It requires `EXTCODEHASH(F) == P256_SOFT_HASH` and `EXTCODEHASH(C) == CHECKS_HASH`, reverting with `BadState()` if either fails; it then sets immutables `CHECKS = C`, `P256_SOFT = F`, and `SELF = address(this)`.

The constructor of `GlauxAccount` takes `F`, `R`, and `C`. It requires `EXTCODEHASH(F) == P256_SOFT_HASH`, `EXTCODEHASH(R) == COLD_HASH`, and `EXTCODEHASH(C) == CHECKS_HASH`, reverting with `BadState()` if any fails. It then sets immutables `COLD = R`, `CHECKS = C`, and `P256_SOFT = F`, and computes `INIT_HASH` from its own address. The `CHECKS` immutable in `GlauxAccount` serves solely the bridge helper for port 3 (`checkPqSpend`, [§5.6](#56-compact-calldata-format)).

Why `GlauxAccount` verifies both `COLD_HASH` and `CHECKS_HASH`: `C` is passed as an explicit constructor argument to `GlauxAccount`, separate from `GlauxCold`'s argument. `COLD_HASH` binds the `C` address embedded in `R`'s runtime, not `GlauxAccount`'s constructor argument. While the canonical deployment manifest passes the same `C` to both constructors, on-chain bytecode does not enforce that equality unless `GlauxAccount` checks `EXTCODEHASH(C) == CHECKS_HASH` directly. With both checks, every deployed `GlauxAccount` is guaranteed to use a `C` with the canonical runtime including `F` and `V`. `CHECKS_HASH` MUST be a single source constant shared by `BR` and `BI`, enforced by a build test that fails if the two literals diverge.

Why each of the three constructors verifies `P256_SOFT_HASH`: `F` is a separate constructor argument of `C`, `R`, and `I`, and `I`'s `F` argument is bound by neither `COLD_HASH` nor `CHECKS_HASH`. `CHECKS_HASH` and `COLD_HASH` bind only the `F` address embedded in `C` and `R`, not the code at that address. With the three checks, every deployed `C`, `R`, and `I` reaches a curve backend that holds the vendored software verifier runtime at construction time. It follows that `F` MUST hold its runtime before `C` is deployed. `P256_SOFT_HASH` MUST be a single source constant shared by `BH`, `BR`, and `BI`, enforced by the same build test.

Why the `GlauxChecks` constructor verifies `SLH_VERIFIER_HASH`: `V` is a constructor argument of `C`, and `CHECKS_HASH` binds only the `V` address embedded in `C`'s runtime, not the code at that address. With `EXTCODEHASH(V) == SLH_VERIFIER_HASH`, every deployed `C` reaches an SLH backend that holds the reference `GlauxSlhVerifier` runtime at construction time, so `V` MUST hold its runtime before `C` is deployed. Because `SLH_VERIFIER_HASH != P256_SOFT_HASH`, the check also implies `V != F`, which keeps the curve backend from being bound as the SLH verifier ([§6.2](#62-reserve-vector-and-epoch)).

The constructor of `GlauxEntry` takes `I`. It computes `INIT_HASH = K(cloneInitCode(I))`, then makes one `STATICCALL` to `I` with the `initHash()` selector (`0xbce633c5`) and requires success, exactly `32 B` of return data, and a returned word equal to `INIT_HASH`, reverting with `BadState()` otherwise; it then sets immutables `IMPL = I` and `INIT_HASH`. An address without code returns no data, other code returns another word or another length, and a `GlauxAccount` runtime running at an address other than `I` reports the creation hash of its own address, so each fails. The check binds `GlauxEntry` to an implementation already running at `I`, so `I` MUST be deployed before `GlauxEntry`. It uses no runtime-hash literal, so the creation code of `GlauxEntry` does not depend on the runtime of `I`.

These literals exist only in creation code (zero bytes of runtime overhead). `C`'s constructor fixes `F` and `V`. No constructor reads `chainId`, block context, balance, or `msg.sender`; the only external state read during construction is `EXTCODEHASH`, and the `initHash()` return value read by the `GlauxEntry` constructor.

Address invariance across chains:

No preimage above contains any network-specific datum (`chainId`, block number, deployer, or deployment order). `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` are compile-time constants. The constructor `EXTCODEHASH` checks and the `GlauxEntry` `initHash()` check decide only between revert and success and never enter runtime code, immutables, or `INIT_HASH`. `SELF` is the `CREATE2` address of `R`, identical on every chain. Thus on any EVM chain, `R` and `I` either do not yet exist or exist with the exact same runtime and address as on every other chain. Given identical `NICK`, salts, toolchain, `F`, `V`, and `c`, the addresses of `C`, `R`, `I`, and the clone account are identical across every EVM chain of the same release. There is no circular dependency: `BH`, `BR`, and `BI` depend on `F`'s runtime only via `P256_SOFT_HASH`; `BH` depends on `V`'s runtime only via `SLH_VERIFIER_HASH` and on neither `R` nor `I`; `BR` depends on `C`'s runtime only via `CHECKS_HASH`; `BI` depends on `R` and `C` only via `COLD_HASH` and `CHECKS_HASH`. Changing `BH`, `BR`, `BI`, `F`, or `V` yields a new release with new addresses, while existing clones keep pointing to their `I`. Splitting the immutable core into `GlauxAccount`, `GlauxCold`, and `GlauxChecks` produces new bytecode and new addresses relative to a monolithic implementation; `glaux` is not yet published and no accounts exist.

Publication (MUST):

- Per-network deployment order: `V` and `F`, then `C`, then `R`, then `I`, then `GlauxEntry`. Anyone may deploy each component via the deterministic deployment factory at `NICK` using the release manifest bytes (no privileged deployer or service).
- The manifest publishes salts, initcodes, runtimes with resolved immutables, hashes, and addresses of `V`, `F`, `C`, `R`, `I`, and `GlauxEntry`. None of `C`, `R`, and `I` can be deployed before `F`; `C` cannot be deployed before `V`; `R` cannot be deployed before `C`, nor `I` before `R`.
- A network is qualified only when all six addresses hold the expected bytecode and evidence confirms that the network's protocol rules preserve the canonical bytecode and dependencies of `C`, `R`, `V`, and `F`. Any network lacking verified identity or permanence remains excluded.
- Wherever `I` exists, `R` and `C` also exist with canonical runtimes, `F` held the vendored runtime when each of them was constructed, and `V` held the `GlauxSlhVerifier` runtime when `C` was constructed: only their canonical initcode can deploy at those `CREATE2` addresses, and neither `C` nor `R` contains `SELFDESTRUCT`, `CALLCODE`, or `DELEGATECALL`. Therefore, the account does not re-check component codehashes on every call.

Missing or faulty `C` (MUST):

- For every live account, `C` exists. Nevertheless, the fallback guard MUST remain in place: if a `STATICCALL` to `C` fails without returning an error from the closed list `L_C`, or returns an unexpected format, that step MUST revert with `BadState()` with zero storage writes ([§5.6](#56-compact-calldata-format)). An address without code returns zero bytes, which fails the format check.
- A rejection by dispatch or an earlier state guard preserves its own error and never touches `C`.
- Hot paths ([§4.1](spec-part-01.md#41-measurement-method)) never depend on `C` or `R`.
- `C`'s constructor requires `V` to hold the `GlauxSlhVerifier` runtime, so `V` exists wherever `C` exists. If `V` is nevertheless absent, only SLH steps revert with `BadState()`; anyone may deploy `V`. `MIGRA` remains composable and submittable by anyone without any server. No authority can enable or disable post-quantum protection, replace `C` or `R`, or alter this binding.

Qualification: `GlauxChecks` and `GlauxCold` carry the same critical security rank as `GlauxAccount` (subject to [§11](spec-part-04.md#11-property-tests) tests and independent review), and their codehashes are locked in CI alongside `GlauxAccount`.

#### GlauxCold, cold-path part of the immutable core

`GlauxCold` (`R`) holds the execution bodies of rare core operations. It is not a replaceable module: no storage slot names it, no signature selects it, modules `A` and `B` do not choose it, and no operation replaces it. It is account code in a second runtime so that `GlauxAccount` remains below the EIP-170 size limit ([§4.1](spec-part-01.md#41-measurement-method)).

Roles (MUST):

- `I` (`GlauxAccount`) holds: dispatch; native, ERC-4337, and ERC-1271 spending; `decodeValidation`; account creation (`initialize`); `publishConfig`; asset reception, hooks, and view functions; unknown-selector handling and module forwarding ([§5.10](#510-dispatch-and-standard-interfaces)); `LOCK` management and execution of every signed `Calls` list.
- `I` also holds the entire `SEL_PQ_SPEND` path ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)): state guard, port 3 via `I`'s own bridge helper, digest recomputation and comparison (`d`, [§5.6](#56-compact-calldata-format)), `LOCK`, `Calls` execution, and `Executed` event. `R` does not participate in `SEL_PQ_SPEND`.
- `R` holds the bodies of: configuration blocks in `SEL_CONFIG` and `SEL_UPDATE_SPEND` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)); `PQCERT` ([§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)); `MIGRA` and `PQMODULE` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)); step 7 of creation when `m >= 1` ([§5.8](#58-atomic-creation-with-full-proofs)); and upgrade tag `0x00` and `classify` ([§8.1](spec-part-03.md#81-upgrade-requirements)).
- `R` executes the state guards for those bodies, its bridge helper to `C`, custody recomputation and comparison ([§5.6](#56-compact-calldata-format)), storage writes, and event emissions. `R` does not verify SLH signatures or call `V`; `C` performs those checks ([§6.2](#62-reserve-vector-and-epoch)). `R` verifies curve signatures only for the current curve pair in `INIT_RESERVE` between ports 7 and 8 ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)), using the backends in [§5.2](#52-key-types) over the per-kind effective vote messages of [§5.7](#57-signature-domains) (`GlauxReserveConfigVote` typed data for a `kind = 4` voter, built from `R`'s own recomputed values).

Boundary between `I` and `R` (MUST):

`I` has a single internal helper reaching `R` (the cold helper), which is the sole site reading immutable `COLD`. The cold helper:

1. Executes `DELEGATECALL` to `COLD` passing the frame's entire `calldata` unmodified, forwarding all available gas, with a zero-length output area.
2. If the call fails, `REVERT`s with the exact return data byte for byte: any error raised in `R` is an error of the account, preserving the 4-byte selector and precedence of [§7](spec-part-03.md#7-operations).
3. If the call succeeds, requires `RETURNDATASIZE == 128` and the first word equal to `1`, otherwise reverts with `BadState()`; then copies the three remaining words `r1`, `r2`, and `r3`.

An address without code returns zero bytes, which fails the format check and reverts with `BadState()` without side effects.

`I` invokes the cold helper only at the six closed entry points below in `v0.3.0` (the two `SEL_UPGRADE` rows represent the future [§8](spec-part-03.md#8-code-upgrades) code-update channel and are not implemented in `v0.3.0` bytecode), exactly once when the listed operation reaches the indicated point:

| Entry | Point in `I` | `R` executes | `r1, r2, r3` | Next, in `I` |
|---|---|---|---|---|
| `SEL_CONFIG` | at dispatch | config ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)), including writes | `0, 0, 0` | done |
| `SEL_PQ_CERT` | at dispatch | [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition), including writes | `0, 0, 0` | done |
| `SEL_MIGRA` | at dispatch | `migra` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)), including writes | `0, 0, 0` | done |
| `SEL_PQ_MODULE` | at dispatch | `pqSetModule` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)), including writes | `0, 0, 0` | done |
| `SEL_UPDATE_SPEND` | at dispatch | `k` update blocks in staged state, without writing | `st, root, p` | final spend |
| `SEL_INIT` with `m >= 1` | at step 7 of [§5.8](#58-atomic-creation-with-full-proofs) | port 9 (`checkBirthProofs`) | `0, 0, 0` | step 8 |
| `SEL_UPGRADE`, tag `0x00` *(future [§8](spec-part-03.md#8-code-upgrades), absent in `v0.3.0`)* | after tag match | [§8.1](spec-part-03.md#81-upgrade-requirements) point 5, including writes | `0, 0, 0` | done |
| `SEL_UPGRADE`, tag `0x01` *(future [§8](spec-part-03.md#8-code-upgrades), absent in `v0.3.0`)* | before value and state | `classify`, port 6 | `0, 0, 0` | [§8.1](spec-part-03.md#81-upgrade-requirements) point 4(a) and delegate to `B` |

"At dispatch" means after matching the selector and after choosing between the base body and forwarding to `A` where [§8](spec-part-03.md#8-code-upgrades) requires forwarding. `I` does not apply the body's state guards; `R` applies them. Outside these six implemented points (eight in the full [§8](spec-part-03.md#8-code-upgrades) design), `I` never accesses `R`. Unused return words are zero and ignored by `I`. `SEL_PQ_SPEND` is not in this list: `I` serves it directly without jumping to `R`. If `R` receives `SEL_PQ_SPEND` or any unlisted selector via `DELEGATECALL`, `R` MUST revert with `BadState()`.

Staged state and spending (MUST):

- For `SEL_UPDATE_SPEND`, `R` reads `STATE_SLOT` and `PQ_ROOT_SLOT`, applies the `k` update blocks, and returns the staged state word, staged PQ root, and byte cursor `p` at the end of the blocks. `I` verifies the final spend against that staged state starting at `p`, writes `PQ_ROOT_SLOT` if it changed, and executes the spend as in [§7.1](spec-part-03.md#71-native-spending); storage writes match [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery) in exact order. Values handed from `R` to `I` are account-verified values computed from signed bytes and, where sourced from `C`, already recomputed and compared under the custody rule ([§5.6](#56-compact-calldata-format)).
- `SEL_PQ_SPEND` does not pass through `R`. `I` reads `STATE_SLOT` and applies the `pqSpend` guard ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)); reads `PQ_ROOT_SLOT`; calls port 3 via `I`'s bridge helper; recomputes `d` and compares it against the response ([§5.6](#56-compact-calldata-format)). `I` then writes `(st + 1) | LOCK`, executes `Calls` starting at byte `15,919`, writes `st + 1`, and emits `Executed(d)` with its own `d`. Between reading `st` and writing `LOCK`, `I` performs a single external call (`STATICCALL` to `C`), during which no storage write is possible, guaranteeing `st` remains current.
- `I` receives a single word `d` from `C` on port 3 and uses it only for comparison. On every other path, `I` receives no words from `C`.

Limits on `R` (MUST):

- `R` has only a `payable` `fallback` (no ABI functions or selectors of its own). It reads the first four bytes of the received `calldata` (the account's calldata) and serves only the six implemented entries above in `v0.3.0` (eight in the full [§8](spec-part-03.md#8-code-upgrades) design); every other input, including `SEL_PQ_SPEND` and unimplemented `SEL_UPGRADE`, reverts with `BadState()`.
- `R` executes only via `DELEGATECALL`. It stores its own address in immutable `SELF` and requires `address(this) != SELF` as its first check, otherwise reverting with `BadState()`. Called directly, `R` reads and writes nothing.
- Excluding data sections and `PUSH` immediates, `R`'s runtime bytecode MUST NOT contain `CALL`, `CALLCODE`, `DELEGATECALL`, `SELFDESTRUCT`, `CREATE`, `CREATE2`, `TLOAD`, `TSTORE`, `BALANCE`, `SELFBALANCE`, or `ORIGIN`. `R` never transfers value, never executes signed `Calls`, and never delegates.
- `R`'s only outbound calls are `STATICCALL` to a closed list: `C` (immutable `CHECKS`); `F` (immutable `P256_SOFT`) and precompiles `0x01`, `0x02`, `0x100` for the curve pair in `INIT_RESERVE`; and `address(this)` to read `initHash()`. No target comes from calldata or storage.
- `R` writes only the storage slots permitted by [§5.5](#55-write-invariants) and [§8](spec-part-03.md#8-code-upgrades) for the active operation, using the same slot constants as `I`. No slot is derived from calldata, and `R` has no state variables of its own.
- State guards follow the logical point specified in [§5.8](#58-atomic-creation-with-full-proofs), [§7](spec-part-03.md#7-operations), and [§8.1](spec-part-03.md#81-upgrade-requirements). `SEL_INIT` enters `R` only after steps 1–6 in `I`. On tag `0x01`, `classify` precedes value and state checks even when `LOCK` is set. On tag `0x00`, [§8.1](spec-part-03.md#81-upgrade-requirements) point 5 applies, including subsequent upgrades. On base bodies of [§7](spec-part-03.md#7-operations) guarded by `LOCK` or `UPGRADED`, `R` checks those guards before calling `C`.
- `INIT_HASH`: `R` does not hold `INIT_HASH` as an immutable; where needed, it reads `initHash()` ([§5.10](#510-dispatch-and-standard-interfaces)) via `STATICCALL` to `address(this)`, requiring success and a 32 B return value, otherwise reverting with `BadState()`. In the clone frame, `initHash()` returns `I`'s immutable.
- The `DELEGATECALL` from `I` to `R` is neither a module forward ([§5.10](#510-dispatch-and-standard-interfaces)) nor an upgrade-module delegation: the return check on `LOCK` and mask `M` does not apply because `R` is the account and updates the state word strictly as prescribed by [§7](spec-part-03.md#7-operations) and [§8](spec-part-03.md#8-code-upgrades).
- Write whitelists in [§5.5](#55-write-invariants) apply per logical invocation: the frames of `I` and `R` count together.

Missing or faulty `R` (MUST):

For every live account, `R` exists. If `DELEGATECALL` to `R` returns without the expected format, `I` reverts with `BadState()` with zero writes and zero `Calls` executed. The final spend of `SEL_UPDATE_SPEND` executes no `Call` after a malformed return. `SEL_SPEND` and `SEL_PQ_SPEND` never touch `R`, so their outcome does not depend on code at `R`'s address.

### 5.2 Key types

| `kind` | Name | Key material (`key`) | Signature in calldata | Verification |
|---:|---|---|---|---|
| 1 | `P256_RAW` | `x \|\| y`, 64 B | `r \|\| s`, 64 B | Precompile `0x100` on digest `d`; if `0x100` rejects and is not present (two-vector probe below), fall back to `P256_SOFT`. |
| 2 | `P256_WEBAUTHN` | `x \|\| y`, 64 B | `adLen(1) \|\| authenticatorData \|\| cfLen(2) \|\| clientDataFields \|\| r \|\| s` | `clientDataJSON = {"type":"webauthn.get","challenge":"<base64url(d), 43 characters>",` \|\| fields \|\| `}`; signed message = `authenticatorData \|\| sha256(clientDataJSON)`; `UP` and `UV` flags (`0x05`) mandatory. |
| 3 | `SECP256K1_RAW` | address, 20 B | `r \|\| vs` (EIP-2098), 64 B | `ecrecover(d)` equals key address and is non-zero. |
| 4 | `SECP256K1_EIP712` | address, 20 B | `r \|\| vs`, 64 B | `ecrecover(keccak256(0x19 \|\| 0x01 \|\| domainSeparator(account) \|\| structHash))` equals key address and is non-zero, where `structHash` is the flat readable struct of the signer's role ([§5.7](#57-signature-domains)), signed directly with no `GlauxAuthorize` or `GlauxVote` wrapper; domain `EIP712Domain(string name,string version,address verifyingContract)` with `"Glaux"`, `"1"`, account address (no `chainId`, preserving cross-network key-change and birth portability). |

Kinds 1–3 verify the role's digest `d` of [§5.7](#57-signature-domains) (`vote_A` for current votes, the wrapped base digest for candidate and birth proofs). `kind = 4` never verifies `d`: its effective message is the EIP-712 digest of the role's flat struct, which carries the same operation fields as `d` in readable form ([§5.7](#57-signature-domains)). The legacy blind envelope `GlauxAuthorize(bytes32 digest)` (`AUTHORIZE_TYPEHASH`) is removed; a signature over it yields `BadAuth()`.

P-256 rules (MUST):

- An answer of `0x100` or `P256_SOFT` is an acceptance only if the call succeeds and returns exactly 32 B equal to `1`. Any other outcome (failed call, empty return, other length, other word) is a rejection.
- If `0x100` accepts the signature, the verdict is final after one call.
- Otherwise the account runs a two-vector presence probe on `0x100`. First it sends a fixed known valid test vector `PV = (PV_H, PV_R, PV_S, PV_X, PV_Y)`. Only if `0x100` accepts `PV` does the account send the negative probe: the same vector with the lowest bit of the digest flipped (`PV_H ^ 1`) and the other four words unchanged, a signature that no conformant P-256 backend accepts. `0x100` is present when it accepts `PV` and rejects the negative probe; its rejection of the signature is then final and `P256_SOFT` is not called. In every other case (`PV` rejected, or both probe vectors accepted), `0x100` decides nothing and the account invokes `P256_SOFT` on the original input, whose answer is the verdict.
- The probe decides only whether a rejection by `0x100` is final. An acceptance by `0x100` at the first call is never re-checked, so the probe does not protect against a `0x100` that accepts invalid signatures ([§10.1](spec-part-04.md#101-assets-and-adversaries)).
- Signature `s` / `n - s` malleability is accepted; replay protection relies solely on nonces. No signature byte acts as an identifier.
- A valid P-256 signature requires a finite point on NIST P-256 with coordinates in the field and `1 <= r, s < curveOrder`. Both `0x100` and `P256_SOFT` MUST produce identical verdicts on these inputs.

WebAuthn rules (MUST):

- `37 <= adLen <= 255`.
- Total `clientDataJSON` length MUST be `<= 2,048 B`, meaning `cfLen <= 1,966` (`2,048` accepted, `2,049` rejected).
- The account does not inspect `rpIdHash` or `signCount`.

secp256k1 rules (MUST):

- Key material is an exact non-zero 20 B address.
- EIP-2098 compact signature requires non-zero `r < secp256k1Order` and `s` in the non-zero lower half of the curve order.
- `ecrecover` returning `address(0)` is an invalid signature.
- Malformed keys, points, or scalars during verification produce `BadAuth()`; wrappers translate outcomes as specified in [§11.2](spec-part-04.md#112-signature-validators). A zero secp256k1 address at creation or as a replacement candidate produces `BadConfig()` before possession proof checks.

Pair authentication and distinct material (MUST):

- In `currentPair(o, d_F)` ([§5.7](#57-signature-domains)), `sameMaterial` compares the raw bytes of the two keys revealed by `o`: the 64 B `x || y` for `kind` 1/2, or the 20 B address for `kind` 3/4, including across different `kind` values on the same curve. A 64 B curve point and a 20 B address are always distinct.
- At the authentication step, if the two revealed key materials are identical, the account MUST revert with `BadAuth()` before verifying signatures, making zero calls to `0x100`, `P256_SOFT`, or `ecrecover` even if a backend is broken.
- When materials are distinct, each signature is verified according to its `kind` over its slot vote: `vote_A(d_F, i, o.slotHashes[i])` for kinds 1–3, or the family's readable vote struct bound to `i` and `o.slotHashes[i]` for `kind = 4` ([§5.7](#57-signature-domains)).
- Control order follows the operation specification ([§7](spec-part-03.md#7-operations)). During configuration updates, reserve-proof parsing precedes `currentPair`, while candidate-key or PQ-proof verification follows it. At creation, equal key material in two slots produces `Duplicate()` ([§5.8](#58-atomic-creation-with-full-proofs)). In `REPLACE` and `ADD`, both typed hashes of the candidate key are compared against the other slots ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### 5.3 Configuration commitment

```text
slotHash(kind, key) = keccak256(uint8 kind || key)                       // 21 B or 65 B preimage
keyId               = keccak256(slhPublicKey)                            // 0 = no fingerprint at that position
pqRoot              = 0                                                  if keyId[0..3] all 0 (then pqEpoch MUST be 0)
                    = keccak256(0x12 || uint32 pqEpoch || keyId[0] || keyId[1] || keyId[2] || keyId[3])   otherwise (pqEpoch >= 1)
X                   = keccak256(0x11 || pqRoot || salt)                    // salt: 32 B, zero at creation; signed newSalt on updates
c                   = keccak256(0x10 || uint8 n || slotHash[0] || ... || slotHash[n-1] || X)    // n in {3, 4}
```

- Tags `0x10`, `0x11`, and `0x12` lie outside the `kind` range (`1..4`), so no preimage of one type can collide with another.
- `X` is always present in an opening (32 opaque bytes): ordinary spending reads neither the PQ vector nor the salt.
- The PQ vector ALWAYS has 4 positions regardless of `n`. Position `j` corresponds to slot `j` by convention only; on-chain, the two are decoupled ([§6.2](#62-reserve-vector-and-epoch)).
- **Salt:** The creation opening `salt` MUST be zero; `initialize` rejects any other value with `BadConfig()` ([§5.8](#58-atomic-creation-with-full-proofs)). The creation commitment is therefore recomputable solely from public keys and fingerprints, with no random secret whose loss could lock the account. Two creations with identical keys and fingerprints yield the same account address. On each curve configuration change, the client chooses a fresh `newSalt` after receiving the new key; `newSalt` is signed inside the update block and emitted in `KeyChanged`. At creation, second-preimage resistance requires that at least one honest key be generated after receiving every third-party key; this is a client ceremony rule, not an on-chain account guarantee. Salt does not protect against a compromised curve quorum choosing `newSalt` and new curve configurations.
- **Separate PQ anchor:** `PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1` stores the full 256-bit PQ root. `initialize(BirthSegment)` ([§5.8](#58-atomic-creation-with-full-proofs)) fixes it before any account use by verifying the full `c` against the `CREATE2` address and all birth proofs, setting `ANCHORED` and `ROTATED`; the `ANCHORED` bit distinguishes a zero PQ root from an uninitialized account. An account MUST NEVER be initialized from a 192-bit comparison alone.
- Once `ANCHORED` is set, every opening that exposes a PQ root MUST satisfy `openedPqRoot == sload(PQ_ROOT_SLOT)` (`BadConfig()` otherwise), in addition to `checkCommitment` for `CurveOpening` and `HashOpening`. `PqOpening` ([§5.6](#56-compact-calldata-format)) exposes only the PQ root without opening the curve commitment; it is used by `MIGRA`, certificates prepended to `MIGRA`, `pqSpend`, `pqSetModule`, and certificates when `MODE_PQ` is set. `REPLACE`, `ADD`, and `REMOVE` copy the root identically; `INIT_RESERVE` (under the reserve initialization rule) from `m < 2` requires two current curve signatures and possession proofs for all added fingerprints. From `m >= 2`, any mutation of the PQ root requires a PQ certificate.
- Ordinary curve spending and ERC-1271 message verification do not read `PQ_ROOT_SLOT`: they neither modify nor exercise PQ authority, and their digests and curve quorums remain protected by the commitment and nonces. PQ operations, configuration changes, and `publishConfig` verify the full 256-bit anchor so an alternative 192-bit commitment collision cannot authorize a different reserve.
- Even if an adversary controls all curve keys, `newSalt`, and slot hashes after a quorum `m >= 2` exists (without holding two PQ keys), any pair of openings with equal `commitmentHigh` but distinct PQ roots MUST fail on the full 256-bit root check. (For `m < 2`, see [§6.7](#67-consequences-of-broken-curves).) Security arguments for `keyId`, 256-bit PQ root, SLH signatures, and 160-bit creation address binding remain subject to pending cryptographic qualification, and no proven quantum security is claimed prior to that qualification.
- At creation, `initialize` receives the typed key and a possession signature for every curve slot (`BirthCurveProofs`), ensuring no slot of an `ANCHORED` account lacks a verified preimage and authenticated on-chain registration. After creation, every new key signs the `CONFIG` struct: the base digest `d_CONFIG` for kinds 1–3, or the EIP-712 digest of the same `GlauxConfig` struct for `kind = 4` ([§5.7](#57-signature-domains), [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)). In the zero state, ERC-4337 and ERC-1271 wrappers return failure; only `validateUserOp` may first complete creation ([§7.2](spec-part-03.md#72-erc-4337-spending)). Registration alone does not prove secret knowledge, signature independence across paths, or future key availability.

### 5.4 State word

`STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1`.

```text
bit  [0, 40)   nonce            uint40   unified spend counter (curve and PQ)
bit  [40, 56)  updateNonce      uint16   curve configuration change counter
bit  56        MODE_PQ          MIGRA applied; irreversible
bit  57        LOCK             set only while a spend executes its Calls
bit  58        ROTATED          set alongside ANCHORED by initialize; commitmentHigh in bits [64, 256)
bit  59        UPGRADED         code-upgrade channel activated ([§8](spec-part-03.md#8-code-upgrades)); 0 prior to qualified activation
bit  60        ANCHORED         public initialization completed; irreversible
bit  [61, 64)  reserved         MUST remain 0
bit  [64, 256) commitmentHigh   upper 192 bits of c, meaningful only when ROTATED is set and MODE_PQ is clear
```

Commitment check (MUST):

On all authorizing paths, `ANCHORED` is checked first and `initialize` always sets `ROTATED` alongside `ANCHORED`, so `checkCommitment` requires `ROTATED` to be set and checks the high 192 bits of `c` against `st` (failing closed with `BadConfig()` whenever `ROTATED` is clear); `initialize` uses the explicit check that the CREATE2 address derived using the full commitment as salt equals the account's 160-bit address in [§5.8](#58-atomic-creation-with-full-proofs):

```text
checkCommitment(st, c):
  require (st & ROTATED) != 0 and ((uint256(c) ^ st) >> 64) == 0   else BadConfig
withCommitment(st, c) = (st & LOW64) | ROTATED | ((uint256(c) >> 64) << 64)
```

Overflow guards (MUST):

- A spend when `nonce == 2^40 - 1` MUST revert with `Overflow()`.
- A curve configuration change when `updateNonce == 2^16 - 1` MUST revert with `Overflow()`.
- A PQ certificate or `INIT_RESERVE` when `pqEpoch == 2^32 - 1` MUST revert with `Overflow()`.
- `pqSetModule` when `moduleEpoch == 2^32 - 1` MUST revert with `Overflow()`.
Every overflow check MUST precede the increment.

Anchor and state bit invariants:

- `PQ_ROOT_SLOT` holds the verified root from creation onward, even when zero; `ANCHORED` distinguishes an initialized zero root from an uninitialized clone. Every present PQ proof MUST pass the full verification in [§5.8](#58-atomic-creation-with-full-proofs).
- `ANCHORED` is mandatory for every path authorizing spending, configuration, PQ operations, modules, ERC-4337 execution, and ERC-1271 validation.
- In the base core, `MIGRA` requires `ANCHORED` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)) and is the sole transition that sets `MODE_PQ` ([§6.4](#64-migra)). The first core upgrade also requires `ANCHORED` ([§8.1](spec-part-03.md#81-upgrade-requirements)). The per-frame delegation check in [§5.10](#510-dispatch-and-standard-interfaces) preserves `ANCHORED` across every accepted delegation. Thus, in any state reachable by conforming code, `MODE_PQ` or `UPGRADED` implies `ANCHORED`. Unknown-selector dispatch also verifies `ANCHORED` even for synthetic inputs.
- In the zero state, `validateUserOp` returns failure before transferring any prefund unless that validation completes creation ([§5.8](#58-atomic-creation-with-full-proofs), [§7.2](spec-part-03.md#72-erc-4337-spending)); `execute4337WithCallGas` reverts with `BadState()`; ERC-1271 returns `0xffffffff`. Asset reception, hooks, and view functions follow their own rules in the zero state.
- `initialize` sets `ROTATED` together with `ANCHORED` by writing `withCommitment(ANCHORED, H.c)` in the same `SSTORE`. Thereafter every curve opening is checked at 192 bits (`2^96` collision bound) rather than 160 bits, using no extra storage slot. Creation on an empty clone remains bounded by the 160-bit `CREATE2` address width.
- With `MODE_PQ` set, no base-core path updates the curve commitment: certificates using `PqOpening` modify only `PQ_ROOT_SLOT`, and `publishConfig` continues to open the full commitment, so after a certificate applied inside `MIGRA` or with `MODE_PQ` set, `publishConfig` fails with `BadConfig()` ([§7.9](spec-part-03.md#79-recovery)). No new `Configured` snapshot of the current state is guaranteed in `MODE_PQ`. The current full root is read via `pqRoot()`; epoch and PQ vector are reconstructed from `PqChanged` events and verified on-chain against that root without any server ([§7.9](spec-part-03.md#79-recovery)).

Publication slot:

- `PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1` packs `uint32 pqEpoch (bits 0–31) || uint16 updateNonce (bits 32–47) || 1 (bit 48)`; bits `[49, 256)` are `0`. It is `0` until the account copy has published. Only `publishConfig` reads it ([§7.9](spec-part-03.md#79-recovery), step 4) and only a successful `publishConfig` writes it. `publishKey(st, pqEpoch) = (1 << 48) | (updateNonce(st) << 32) | pqEpoch`; bit `48` distinguishes `(0, 0)` from an unwritten slot.
- A copy's configuration state is `(updateNonce, pqEpoch)`. `updateNonce` resides in bits `[40, 56)` of `STATE_SLOT`; `pqEpoch` is the epoch from the `HashOpening` that passes `checkCommitment` and the full root check ([§7.9](spec-part-03.md#79-recovery), steps 2–3). Every path modifying the configuration opened by `HashOpening` increments at least one counter: every `REPLACE`, `ADD`, `REMOVE`, and `INIT_RESERVE` block increments `updateNonce` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)); `INIT_RESERVE` and every certificate (including inside `MIGRA`) increment `pqEpoch` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). Neither counter ever decreases, so a state key never repeats on the same copy. Curve or PQ spending, `MIGRA` with zero prepended certificates, `pqSetModule`, reception, hooks, views, and ERC-4337/1271 wrappers outside creation do not change the configuration state. The `Configured` event emitted by `initialize` is not a publication ([§7.9](spec-part-03.md#79-recovery)).

Module slots (after `MIGRA` or under [§8](spec-part-03.md#8-code-upgrades)):

- `MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1` packs `address module (bits 0–159) || uint32 moduleEpoch (bits 160–191)`.
- `MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1` stores the expected `extcodehash` of the module.
- Apart from `STATE_SLOT`, `PQ_ROOT_SLOT`, `PUBLISHED_SLOT`, `MODULE_SLOT`, and `MODULE_HASH_SLOT`, no other storage slots exist in the base core.

### 5.5 Write invariants

All storage-write invariants below MUST hold (to be verified by state-transition property tests in [§11.3](spec-part-04.md#113-state-transitions)):

- **Initialization:** writes `STATE_SLOT` (`ANCHORED`, `ROTATED`, and `commitmentHigh`) and `PQ_ROOT_SLOT`, once only.
- **Native curve or PQ spend, `REPLACE`, `ADD`, `REMOVE`:** write ONLY `STATE_SLOT`.
- **`INIT_RESERVE` ([§6.2](#62-reserve-vector-and-epoch)) and standalone PQ certificate with `MODE_PQ` clear:** write `STATE_SLOT` and `PQ_ROOT_SLOT` (resulting full root). Standalone PQ certificate with `MODE_PQ` set writes ONLY `PQ_ROOT_SLOT`.
- **`MIGRA`:** writes `STATE_SLOT`, `MODULE_SLOT`, and `MODULE_HASH_SLOT`, preserving `PQ_ROOT_SLOT` unless prepended certificates are present. Any certificates prepended to `MIGRA` update only `PQ_ROOT_SLOT`; `MIGRA` writes `STATE_SLOT`.
- **`pqSetModule`:** writes ONLY `MODULE_SLOT` and `MODULE_HASH_SLOT`; `STATE_SLOT` and `PQ_ROOT_SLOT` remain unchanged byte for byte. Replay is prevented by `nextEpoch` in the digest ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)); no `STATE_SLOT` write is permitted.
- **Successful `publishConfig`:** writes ONLY `PUBLISHED_SLOT` ([§7.9](spec-part-03.md#79-recovery)); `STATE_SLOT`, `PQ_ROOT_SLOT`, `MODULE_SLOT`, and `MODULE_HASH_SLOT` remain unchanged byte for byte. Failed `publishConfig` writes nothing. No other path, including `initialize`, writes `PUBLISHED_SLOT`.
- **Reception, hooks, ERC-1271, and views:** write nothing. On a copy where ERC-1271 is forwarded to a module ([§5.10](#510-dispatch-and-standard-interfaces)), this rests on module obligation 4(g) of [§8.1](spec-part-03.md#81-upgrade-requirements).
- **Per-invocation scope:** whitelists apply to the direct effects of each logical invocation (including the clone's `DELEGATECALL`). An explicitly invoked child frame applies its own whitelist. An ancestor revert rolls back all child writes and events.
- **ERC-4337:** only successful creation inside the validation self-call writes `STATE_SLOT` and `PQ_ROOT_SLOT` and emits `Configured` followed by the `n` birth `Discover` logs ([§7.2](spec-part-03.md#72-erc-4337-spending), [§7.10](spec-part-03.md#710-errors-and-events)); the `decodeValidation` view writes nothing. Execution may invoke paths explicitly authorized in the batch, each obeying its own write rules without overwriting state upon return.

Adding the separate PQ anchor modifies creation and configuration gas costs without adding any `SLOAD` to ordinary curve spending; full gas measurements for these paths remain pending qualification ([§4.3](spec-part-01.md#43-continuous-integration-measurements)).

### 5.6 Compact calldata format

All integers are big-endian with zero ABI padding. Every operation MUST consume `calldatasize` exactly: one extra or missing byte MUST revert with `BadEncoding()`. Any field outside its permitted domain MUST revert with `BadEncoding()`. The grammar below is closed; no unlisted construct exists.

**Elements** (every element MUST be parsed solely by its canonical `GlauxCodec` parser):

| Element | Bytes | Rules |
|---|---|---|
| `validUntil` | 5 | Non-zero, otherwise `Expired()`; on native and ERC-1271 paths `block.timestamp <= validUntil` (otherwise `Expired()`); in ERC-4337 validation only `!= 0` is checked here, delegating timestamp enforcement to `EntryPoint` without invoking `TIMESTAMP` (per ERC-7562 `OP-011`). |
| `hdr` | 1 | bits `0–1`: `i0`; bits `2–3`: `i1`; bit `4`: `n4` (`n = 4` if `1`, else `3`); bits `5–7`: `0`; `i0 < i1 < n`. |
| `CurveOpening` | var | `hdr`; for `j = 0..n-1`: if `j in {i0, i1}` then `kind(1) \|\| key(64 if kind in {1,2}; 20 if kind in {3,4})`, else `slotHash(32)`; then `X(32)`. `kind in {1,2,3,4}`. The parser accepts a syntactically valid opening even when the two revealed slots carry the same curve point or address (including across different kinds on the same curve); material equality reverts with `BadAuth()` at `currentPair` ([§5.2](#52-key-types), [§5.7](#57-signature-domains)). |
| `CurveSig(kind)` | var | `kind` 1, 3, 4: 64 B; `kind` 2: `adLen(1)` in `[37, 255]`, `authenticatorData(adLen)`, `cfLen(2)` `<= 1,966`, `fields(cfLen)`, `r(32)`, `s(32)`. |
| `Calls` | var | `count(1)` in `[0, 255]`; per element: `to(20)`, `vlen(1)` in `[0, 32]`, `value(vlen)` canonical (zero iff `vlen == 0`, otherwise first byte non-zero), `minCallGas(4)` uint32 big-endian in `[1, 2^32 - 1]`, `dlen(3)`, `data(dlen)`. Missing, truncated, or zero `minCallGas` reverts with `BadEncoding()`. Zero elements when `count == 0`. |
| `UpdateBlock` | var | `CurveOpening \|\| CurveSig(kind0) \|\| CurveSig(kind1) \|\| op(1) \|\| index(1) \|\| oldPqRoot(32) \|\| oldSalt(32) \|\| newSalt(32)`; `REPLACE` and `ADD` append `newKind(1) \|\| newKey \|\| CurveSig(newKind)`; `REMOVE` has no tail; `INIT_RESERVE` appends `PqOpeningOld(132) \|\| newKeyIds(128) \|\| ReserveProofs(A)` per the reserve initialization rule ([§6.2](#62-reserve-vector-and-epoch)), with complete proofs and no count prefix. |
| `HashOpening` | var | `n(1)` in `{3, 4}`; `slotHash * n`; `pqEpoch(4)`; `keyId * 4`; `salt(32)`. All-zero PQ vector iff `pqEpoch == 0`, otherwise `pqEpoch >= 1` (`BadEncoding()`); at creation, `pqEpoch` must be `0` or `1`, `salt == 0`, and non-zero fingerprints distinct (`BadConfig()`, [§5.8](#58-atomic-creation-with-full-proofs)). |
| `PqOpening` | 132 | `pqEpoch(4)`; `keyId * 4`. If all `keyId` are `0` then `pqEpoch` MUST be `0`, otherwise `>= 1`. Carries no curve slots or salt; checked only against the PQ anchor ([§6.2](#62-reserve-vector-and-epoch)). |
| `PqSig` | 7,889 | `index(1)` in `[0, 3]`; `pk(32)`; `sig(7,856)`; `1 + 32 + 7,856 = 7,889 B` (external FIPS 205 final parameter sizes; sum derived). |
| `PqPair` | 15,778 | `PqSig_a \|\| PqSig_b`; normative concatenation of two `PqSig` items. Each leg obeys `PqSig` syntax (`index in [0, 3]`, fixed widths). Leg ordering and binding belong to `PqPair` authentication ([§6.2](#62-reserve-vector-and-epoch)), where `a > b` or `a == b` reverts with `BadAuth()`. |
| `BirthCurveProofs(n)` | var | For `j = 0..n-1`: `kind(1) \|\| key(64 if kind in {1,2}; 20 if kind in {3,4}) \|\| CurveSig(kind)`, with `n` from the preceding `HashOpening`; `kind in {1,2,3,4}`, else `BadEncoding()`. Element byte lengths: `85 B` (`kind` 3/4), `129 B` (`kind` 1), `169..2,353 B` (`kind` 2). Semantic checks in `initialize` ([§5.8](#58-atomic-creation-with-full-proofs)): non-zero address for `kind` 3/4 and `slotHash(kind, key) == slotHash[j]` (`BadConfig()`); pairwise distinct curve points or addresses including across same-curve kinds (`Duplicate()`); Birth-family signature (`BadAuth()`). |
| `BirthPqProofs` | var | One `PqSig` per non-zero fingerprint in `H`, in strictly increasing index order; no count byte transmitted; final SLH-DSA-SHA2-128s format. |
| `BirthSegment` | var | `HashOpening \|\| BirthCurveProofs(n) \|\| BirthPqProofs`; exact byte consumption; final PQ format. |
| `PqOpeningOld` | 132 | Identical layout to `PqOpening`, including the canonical all-zero opening; in `op = 4`, verified against the current anchor without requiring `root != 0` ([§6.2](#62-reserve-vector-and-epoch)). |
| `ReserveProofs(A)` | var | One `PqSig` for each `i` with `V[i] == 0` and `W[i] != 0`, in strictly increasing index order; no proofs for unchanged or zero positions; no count byte transmitted; final SLH-DSA-SHA2-128s format. |
| `NewKeyProofs` | var | One `PqSig` for each non-zero fingerprint in `W` absent from all four positions of `V`, in strictly increasing order of new positions; no proof when an existing fingerprint merely moves position; no count byte transmitted; final SLH-DSA-SHA2-128s format. |
| `CertOpening` | var | `HashOpening` for standalone certificates when `MODE_PQ` is clear, `PqOpening` when `MODE_PQ` is set or for certificates prepended to `MIGRA` ([§6.3](#63-deferred-post-quantum-certificate)); not a separate wire layout. |

Configuration `op` values: `REPLACE = 1`, `ADD = 2`, `REMOVE = 3`, `INIT_RESERVE = 4`; any other value MUST revert with `BadEncoding()`. For `INIT_RESERVE`, `index` MUST be `0`, governed exclusively by the reserve initialization rule ([§6.2](#62-reserve-vector-and-epoch), [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)).

**Codec execution location (MUST):**

`GlauxCodec` is a single source library of internal functions compiled identically into each runtime that uses it (`GlauxAccount`, `GlauxCold`, `GlauxEntry`, and `GlauxChecks`), with no modified or error-code-returning duplicate parsers. In every runtime, a grammar error terminates via frame revert. Inside `GlauxChecks`, that revert crosses the `STATICCALL` boundary as 4 bytes and the account propagates it per the bridge ABI below.

`PqPair`, `NewKeyProofs`, `ReserveProofs`, and the `0x00` upgrade body parser are reached only in `GlauxChecks`; `BirthSegment`, `PqSig`, and the curve productions are also reached in the account. Under custody recomputation, after receiving a valid response from `GlauxChecks`, the account re-reads fixed fields of `UpdateBlock`, the candidate key with its `CurveSig`, `HashOpening`, `PqOpening`, and `newKeyIds` using the exact same `GlauxCodec` source readers over the immutable `calldata` bytes. Specifically, custody recomputation runs in `GlauxCold` for ports 1, 2, and 4–10 (reading the exact account `calldata` forwarded from `GlauxAccount`), and in `GlauxAccount` for port 3 (reading `validUntil` with the elementary reader and `Calls` with the curve-spend reader).

**Codec extensions (MUST):**

`GlauxCodec` MUST preserve pure reverting grammar semantics with unchanged base parsers for `validUntil`, `hdr`, `CurveOpening`, `CurveSig`, `HashOpening`, `PqOpening`, `PqSig`, and `PqPair`, while `Calls` enforces the mandatory `minCallGas` field across all consumers (one parser per element). The parsers, hashing, oracle, kit, SDK, and vectors MUST be requalified against this layout. In addition, `GlauxCodec` MUST implement:

1. the `UpdateBlock` tail for `op = 4` (`PqOpeningOld(132) || newKeyIds(128) || ReserveProofs(A)`), rejecting any legacy `newKeyIds`-only tail;
2. `BirthCurveProofs(n)`, `BirthPqProofs`, `BirthSegment`, and the `GlauxEntry` prefix `c || birthLen || BirthSegment`;
3. `NewKeyProofs` inside certificates;
4. the ERC-4337 signature split into ordinary prefix and optional birth suffix;
5. the `0x00` upgrade body parser.

No parser for any of these productions may exist outside `GlauxCodec`, and every added or modified parser MUST satisfy the negative grammar and mutation tests in [§11.1](spec-part-04.md#111-calldata-parser).

**Operations (4-byte selector + body):**

Compact selectors are defined as `bytes4(keccak256(<string>))`.

| Selector (string) | Body |
|---|---|
| `SEL_SPEND` (`"glaux.spend"`) | `validUntil \|\| CurveOpening \|\| CurveSig \|\| CurveSig \|\| Calls` |
| `SEL_UPDATE_SPEND` (`"glaux.updateAndSpend"`) | `k(1)` in `[1, 255]` `\|\| UpdateBlock * k \|\|` body of `SEL_SPEND` |
| `SEL_CONFIG` (`"glaux.config"`) | `UpdateBlock` |
| `SEL_PQ_CERT` (`"glaux.pqCert"`) | `k(1)` in `[1, 4]` `\|\| (CertOpening \|\| newKeyId * 4 \|\| PqPair \|\| NewKeyProofs) * k`; `CertOpening` is `HashOpening` if `MODE_PQ` is clear, `PqOpening` if `MODE_PQ` is set; `k <= 4` is the grammatical bound (qualified `k` and `q` counts are subject to [§11.5](spec-part-04.md#115-gas)) |
| `SEL_MIGRA` (`"glaux.migra"`) | `k(1)` in `[0, 4]` `\|\| (PqOpening \|\| newKeyId * 4 \|\| PqPair \|\| NewKeyProofs) * k \|\| PqOpening \|\| module(20) \|\| moduleCodeHash(32) \|\| PqPair`; `k <= 4` is the grammatical bound. The certificate count `k` and total new-fingerprint count `q` require gas qualification under [§11.5](spec-part-04.md#115-gas). |
| `SEL_PQ_SPEND` (`"glaux.pqSpend"`) | `validUntil \|\| PqOpening \|\| PqPair \|\| Calls` |
| `SEL_PQ_MODULE` (`"glaux.pqSetModule"`) | `PqOpening \|\| module(20) \|\| moduleCodeHash(32) \|\| PqPair` |
| `SEL_PUBLISH` (`"glaux.publishConfig"`) | `HashOpening` |
| `SEL_UPGRADE` (`"glaux.upgrade"`, `0x0a802238`) | `0x00 \|\| n(4) \|\| destination(20) \|\| codeHash(32) \|\| PqOpening(132) \|\| votes` or `0x01 \|\| payload` per [§8.1](spec-part-03.md#81-upgrade-requirements) |
| `SEL_INIT` (`"glaux.initialize"`) | Full `BirthSegment`; `n in {3, 4}`, `m in 0..4` distinct, `pqEpoch in {0, 1}`, zero `salt`; all proofs per [§5.8](#58-atomic-creation-with-full-proofs) |
| `SEL_EXEC4337` (`"glaux.execute4337WithCallGas"`) | `expectedConfig(32) \|\| expectedUpdateNonce(2) \|\| Calls`; validator requires this selector in signed `callData` even when `count == 0` and rejects the previous execution selector even if the remaining bytes satisfy the new grammar. Selector qualification MUST test the new selector against every current selector and the previous execution selector |
| ERC-4337 signature (`userOp.signature`) | `validUntil \|\| CurveOpening \|\| CurveSig \|\| CurveSig \|\| [BirthSegment]`; boundary determined solely by prefix parsing, suffix either absent or complete ([§7.2](spec-part-03.md#72-erc-4337-spending)); `m >= 1` creation excluded from canonical mempool ([§7.2](spec-part-03.md#72-erc-4337-spending)) |
| ERC-1271 signature (`signature`) | `validUntil \|\| CurveOpening \|\| CurveSig \|\| CurveSig` |

`CurveOpening` and `HashOpening` are transport envelopes reconstructible only under the rules of [§6.3](#63-deferred-post-quantum-certificate); transport bytes MUST NOT be confused with signed authorization or immutable `UserOperation` calldata. `PqOpening` depends solely on `PQ_ROOT_SLOT`: `REPLACE`, `ADD`, and `REMOVE` do not invalidate it, whereas pre-quorum `op = 4` changes must be delivered first ([§7.5](spec-part-03.md#75-device-replacement)).

In the `0x00` upgrade body:

- `GlauxCodec` counts the non-zero positions among the four `keyId` entries in `PqOpening` solely to select which vote production to parse (`votes = PqPair` of `15,778 B` when `>= 2` non-zero positions; `votes = CurveOpening || CurveSig(kind0) || CurveSig(kind1)` in `hdr` order when `0` or `1`). Authority always requires the subsequent full `PQ_ROOT_SLOT` check.
- `hdr` specifies the curve slots; `n` is the upgrade epoch. No extra count, discriminant, or length field is transmitted.
- Exact consumption to `calldatasize` is verified before checking openings and signatures. The PQ branch totals `15,971` bytes including the 4-byte selector.
- Step 4 of [§8.1](spec-part-03.md#81-upgrade-requirements) point 5 checks, in order: (1) exact grammar ([§5.6](#56-compact-calldata-format)), else `BadEncoding()`; (2) `P.pqRoot == sload(PQ_ROOT_SLOT)` over all 32 B, else `BadConfig()` (canonical zero `PqOpening` applies when `m == 0`; if `MODE_PQ` is set and `m < 2`, revert `BadConfig()` without curve authentication; if `m < 2` and `MODE_PQ` is clear, require `checkCommitment(st, o.c)`, else `BadConfig()`); (3) compute `d = wrap_A(structHash)` ([§5.7](#57-signature-domains)) and verify `PqPair(d, P.keyIds)` if `m >= 2` (with no curve opening) or `currentPair(o, d)` if `m < 2`, reverting `BadAuth()` on predicate failure or `BadState()` on SLH verifier infrastructure failure ([§6.2](#62-reserve-vector-and-epoch), [§7.10](spec-part-03.md#710-errors-and-events)); (4) require `destination != address(0)`, `destination.code.length > 0`, and `extcodehash(destination) == codeHash`, else `NoModule()`. No module delegation is used to verify upgrade authorization.

Selector uniqueness (MUST):

All 10 compiled compact selectors in `v0.3.0` (11 in the full [§8](spec-part-03.md#8-code-upgrades) design including `SEL_UPGRADE`, which is absent in `v0.3.0`) MUST be pairwise distinct and distinct from all 12 exposed ABI selectors ([§5.10](#510-dispatch-and-standard-interfaces)), including ERC-165, ERC-721/1155/777 receiver hooks, ERC-1271, ERC-4337, and `decodeValidation(uint8,bytes,bytes,bytes32)`.

#### ABI between the account and GlauxChecks

In `v0.3.0`, `C` (`GlauxChecks`) exposes the **8** non-upgrade ports below (`checkUpgrade` and `classify` are future [§8](spec-part-03.md#8-code-upgrades) design absent from `v0.3.0`, bringing the full specified table to 10 ports). The account retains its 12 ABI selectors and 10 compact selectors in `v0.3.0` (11 with future `SEL_UPGRADE`); `GlauxCold` exposes no selectors of its own ([§5.1](#51-components-and-addresses)).

Every port has the identical external `view` signature `(uint256 w0, bytes32 w1, bytes32 w2, bytes body)`. Request layout is `selector || abi.encode(w0, w1, w2, body)`: four head words (the fourth equal to `0x80`), followed by `body.length`, `body` bytes, and zero padding to a 32 B boundary. The account constructs only canonical requests; any unused head word is set to `0` and ignored by `C`.

| Canonical signature | Selector | Response |
|---|---|---:|
| `checkCertificates(uint256,bytes32,bytes32,bytes)` | `0x19104442` | 800 B |
| `checkMigra(uint256,bytes32,bytes32,bytes)` | `0xe1d5d0b5` | 800 B |
| `checkPqSpend(uint256,bytes32,bytes32,bytes)` | `0xf54f2be0` | 32 B |
| `checkPqModule(uint256,bytes32,bytes32,bytes)` | `0x5904dbe9` | 96 B |
| `checkUpgrade(uint256,bytes32,bytes32,bytes)` *(future [§8](spec-part-03.md#8-code-upgrades), absent in `v0.3.0`)* | `0x94e68094` | 64 B |
| `classify(uint256,bytes32,bytes32,bytes)` *(future [§8](spec-part-03.md#8-code-upgrades), absent in `v0.3.0`)* | `0x565a9174` | 32 B |
| `checkReserve(uint256,bytes32,bytes32,bytes)` | `0xd9dcd5b0` | 224 B |
| `checkReserveProofs(uint256,bytes32,bytes32,bytes)` | `0x6b6be6fa` | 32 B |
| `checkBirthProofs(uint256,bytes32,bytes32,bytes)` | `0xa095c6d6` | 32 B |
| `checkChange(uint256,bytes32,bytes32,bytes)` | `0x9c9de7a8` | 224 B |

These selectors (8 compiled in `v0.3.0`, 10 in the full [§8](spec-part-03.md#8-code-upgrades) design) are pairwise distinct and distinct from all 22 selectors of the `v0.3.0` account (23 with `SEL_UPGRADE`, [§5.10](#510-dispatch-and-standard-interfaces)). None is an entry point on the account.

Bridge helper, one per calling runtime (MUST):

Two runtimes invoke `C`: `GlauxCold` holds the bridge helper for ports 1, 2, and 4–10 ([§5.1](#51-components-and-addresses)), and `GlauxAccount` holds its own bridge helper exclusively for port 3 (called from a single site in `SEL_PQ_SPEND`). Both helpers MUST be compiled from the exact same internal source function, each reading its own runtime's `CHECKS` immutable (at most one read site per runtime). Below, "the account" refers to `R` in the clone frame except on port 3 and where `I` is named.

Given `selector`, `w0`, `w1`, `w2`, a calldata slice `[from, from + len)`, and expected response byte length `size`, the helper:

1. Builds the canonical request in memory, copying `[from, from + len)` unmodified.
2. Executes `STATICCALL` to `CHECKS` with a zero-length output buffer.
3. If the call fails: if `RETURNDATASIZE == 4` and the 4-byte selector belongs to the closed list `L_C`, `REVERT`s with those 4 bytes; in every other failure case, reverts with `BadState()`.
4. If the call succeeds: if `RETURNDATASIZE != size`, reverts with `BadState()`; otherwise copies exactly `size` bytes.

`L_C = { BadEncoding(), BadConfig(), BadAuth(), Expired(), Overflow(), Duplicate(), BadState() }`. `NoModule()` is NOT in `L_C` (`C` never produces it; only the account does after a valid response). The bridge uses the same `L_C` for every port. Within canonical `C`, only port 10 produces `Duplicate()` and only port 3 produces `Expired()`.

"Every other failure case" includes codeless target address, empty revert, `Panic`, `Error(string)`, revert data of length != 4, selector outside `L_C`, and out-of-gas in `C`. None of these can succeed or mutate one `L_C` error into another. Any `L_C` error raised by `C` reaches the caller with the identical 4 bytes and precedence as an inline implementation.

After copying `size` bytes, the account validates the port-specific fields below; any out-of-range value, non-zero reserved word, or non-zero unused record reverts with `BadState()`. The account never inspects revert data beyond 4 bytes and never runs a fallible `abi.decode` on `C`'s response. Specifically:

- For ports 1 and 2: `body` MUST be non-empty, `k` MUST equal the leading byte, and every used `pqEpoch` MUST be non-zero.
- For ports 2 and 4: `validModulePair` MUST hold.
- For port 4: `nextEpoch` MUST equal `inputEpoch + 1` without wrap.
- For port 7: `consumed == 260 + 7,889 * a` with `a in [1, 4]` and `consumed <= len`.
- Port 8 uses the exact same `from` and `len` as port 7 and the digest `d` authenticated by `currentPair`.
- The account MUST retain sufficient gas to execute steps 3 and 4 after a failure in `C`, subject to standard EVM gas limits.
- Any account guard failing before the bridge call preserves its own error with zero calls to `C`.

Common rules for `C` (MUST):

The account is `CALLER` ([§5.1](#51-components-and-addresses)). Parsers are those of `GlauxCodec` applied to `body` from byte `0` to `body.length`. Every application error reverts with only the 4-byte error selector. Malformed ABI requests or non-zero `callvalue` revert (which an account would map to `BadState()`, though conforming accounts never emit them). `C` does not enforce `ANCHORED`, `LOCK`, `MODE_PQ`, or `UPGRADED` guards; those remain in the account (base core or module `A`). `C` reads state bits only where a formula requires them. `PqPair` and the SLH driver follow [§6.2](#62-reserve-vector-and-epoch); `currentPair` and votes follow [§5.7](#57-signature-domains); curve backends follow [§5.2](#52-key-types) with `CALLER` in the `kind = 4` EIP-712 domain.

Port definitions (`X = (w0, w1, w2)`; response words are 32 B right-aligned integers):

1. `checkCertificates` (standalone `PQCERT`): `X = (st, sload(PQ_ROOT_SLOT), INIT_HASH)`, `body = calldata[4:]`. `C` executes [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition) across the whole batch (`k in [1, 4]`, each certificate in order, exact end of batch), using `HashOpening` if `MODE_PQ` is clear in `st` or `PqOpening` if set. Response (25 words): `stFinal`, `rootFinal`, `0`, `0`, `k`, plus four 5-word `(pqEpoch, keyIds[4])` records (first `k` populated in certificate order, remaining zeroed; each matching the ABI payload of `PqChanged`). Errors: `BadEncoding`, `BadConfig`, `Overflow`, `BadAuth`, `BadState`. Account checks `1 <= k <= 4` and every used `pqEpoch <= 2^32 - 1`, then recomputes and compares every record, `rootFinal`, and `stFinal` (else `BadState()`).
2. `checkMigra`: `X = (0, sload(PQ_ROOT_SLOT), 0)`, `body = calldata[4:]`. `C` executes post-guard `MIGRA` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)): `k in [0, 4]`, `k` certificates always with `PqOpening`, and trailing fields in [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement) order. Response (25 words): `0`, `rootFinal`, `module`, `moduleCodeHash`, `k`, plus four 5-word records as above. Errors: `BadEncoding`, `BadConfig`, `Overflow`, `BadAuth`, `BadState`. Account checks `k <= 4`, every used `pqEpoch <= 2^32 - 1`, and `module < 2^160`, then recomputes and compares records, `rootFinal`, `module`, and `moduleCodeHash` (else `BadState()`).
3. `checkPqSpend`: `X = (st, sload(PQ_ROOT_SLOT), 0)`, `body = calldata[4:]`. `C` executes `pqSpend` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)) from grammar through `PqPair`: full body to exact end; `validUntil != 0` and `TIMESTAMP <= validUntil` (`Expired`); matching non-zero root; `nonce(st) < 2^40 - 1` (`Overflow`); `PqPair` on `d_PQSPEND` with `CHAINID` and `nonce(st)`. Response (1 word): `d_PQSPEND`. Errors: `BadEncoding`, `Expired`, `BadConfig`, `Overflow`, `BadAuth`, `BadState`. Called by `GlauxAccount` (`I`) after the `pqSpend` state guard. `Calls` starts at fixed offset `15,919` (`4 + 5 + 132 + 15,778`) in account calldata; `I` recomputes `d_PQSPEND` over those `Calls` and compares it against the response (else `BadState()`), then executes `Calls` from offset `15,919` using `GlauxCodec.readCall` and emits `Executed(d)` with `I`'s recomputed `d`.
4. `checkPqModule`: `X = (schemaWord, sload(PQ_ROOT_SLOT), 0)`, where `schemaWord` is `MODULE_SLOT` in the base core or `Q` when called by module `A` ([§8.1](spec-part-03.md#81-upgrade-requirements)); `body = calldata[4:]`. `C` executes post-guard `pqSetModule` ([§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)): exact body end, matching non-zero root, `validModulePair`, `moduleEpoch = uint32(schemaWord >> 160) < 2^32 - 1`, `PqPair` on `d_PQMODULE` with `moduleEpoch + 1`. Response (3 words): `nextEpoch`, `module`, `moduleCodeHash` (matching `ModuleChanged` ABI data). Errors: `BadEncoding`, `BadConfig`, `Overflow`, `BadAuth`, `BadState`. Account checks `1 <= nextEpoch <= 2^32 - 1` and `module < 2^160`, then compares all three words against its own values (else `BadState()`).
5. `checkUpgrade` (point 5, tag `0x00`): `X = (st, sload(PQ_ROOT_SLOT), INIT_HASH)`, `body = calldata[5:]` (`n(4) || destination(20) || codeHash(32) || PqOpening(132) || votes`). `C` executes steps (1)–(3) above: exact grammar, anchor/mode/commitment, `UPGRADE` digest with `n` read from `body`, `PqPair` if `m >= 2` or `currentPair` if `m < 2`. On the curve branch `C` verifies both signatures using [§5.2](#52-key-types) backends; the account does not verify signatures for point 5. Response (2 words): `destination`, `codeHash`. Errors: `BadEncoding`, `BadConfig`, `BadAuth`, `BadState`. Account checks `destination < 2^160` and compares `destination` and `codeHash` against bytes `[9, 61)` that it reads itself (else `BadState()`), then runs step (4) on its own values (`NoModule()` if `destination` is zero, codeless, or `extcodehash(destination) != codeHash`) and writes `(destination, n)` from bytes `[9, 29)` and `[5, 9)`.
6. `classify` (tag `0x01`): `X = (L, p, 0)`, empty `body`. `L` is the payload byte length after the tag; `p` holds the first four payload bytes left-aligned (right-padded with zero if `L < 4`). `C` reverts with `BadEncoding()` if `L == 0`; if `1 <= L <= 3`, the payload is unknown; if `L >= 4`, `C` reverts with `BadEncoding()` if `p` matches any of the 23 known internal selectors (the 12 ABI ports of [§5.10](#510-dispatch-and-standard-interfaces) plus the 11 compact selectors of [§5.6](#56-compact-calldata-format), including `SEL_UPGRADE`). Response (1 word): `1`. Errors: `BadEncoding`. Account requires word `== 1`. The 23-selector table MUST be generated from the exact same list as account dispatch (an automated test MUST compare the two lists). The full original slice is forwarded to `B`; `C` sees only `L` and `p`.
7. `checkReserve` (pure PQ portion of an `INIT_RESERVE` block, before the curve pair): `X = (stagedSt, stagedPqRoot, 0)`. Port 10 has already checked the block's `pqRoot` against `stagedPqRoot` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)). `body = calldata` starting at `PqOpeningOld` for `len = min(31,816, remaining bytes)` (`31,816 = 132 + 128 + 4 * 7,889`). `C` checks in order ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)): canonical `PqOpeningOld` and `newKeyIds`; `root(P) == pqRoot`; distinct `V` with `m(V) < 2`; preservation; non-empty `A` and distinct `W`; `P.epoch < 2^32 - 1`; `updateNonce(st) < 2^16 - 1`; exact grammar of `ReserveProofs(A)`. Response (7 words): `pqRoot'`, `consumed`, `newEpoch`, `W[0..3]` (last five words match `PqChanged` ABI data; `consumed = 260 + 7,889 * |A|`). Errors: `BadEncoding`, `BadConfig`, `Overflow`. Account requires `consumed <= len` and `1 <= newEpoch <= 2^32 - 1`, then re-reads `PqOpeningOld` and `newKeyIds`, recomputes and compares `pqRoot'`, `newEpoch`, `W`, and `consumed` (else `BadState()`). The block ends at `from + consumed`, and `PqChanged`, `d`, `X'`, and `c'` use the recomputed values.
8. `checkReserveProofs` (addition possession proofs, after the curve pair): `X = (0, d, 0)`, where `d` is the account-computed wrapped `CONFIG` digest of the block; `body` is the same slice as port 7. `C` re-parses `PqOpeningOld`, `newKeyIds`, and `ReserveProofs(A)` and verifies for each `i` in increasing `A` order: index (`BadEncoding`), `keccak256(pk) == W[i]` (`BadAuth`), and SLH signature on `PQRESERVEKEY(d, root(P), pqRoot', i, W[i])`. Response (1 word): `1`. Reachable errors: `BadAuth`, `BadState`. Account requires word `== 1`. Called only after port 7 and `currentPair` succeed on the same bytes; standalone calls authorize nothing.
9. `checkBirthProofs` (step 7 of [§5.8](#58-atomic-creation-with-full-proofs) when `m >= 1`): `X = (0, 0, 0)`, `body = calldata[4:]` (`BirthSegment`). `C` re-parses with `GlauxCodec.birthSegment` to exact end, then for each non-zero fingerprint in increasing index order checks `keccak256(pk) == keyId[j]` (`BadAuth`) and SLH signature on `BIRTHPQ(H.c, j, keyId[j])`. Response (1 word): `1`. Reachable errors: `BadAuth`, `BadState`. Account requires word `== 1`. `I` has already completed steps 1–6 of [§5.8](#58-atomic-creation-with-full-proofs) (including step 2 grammar and `CREATE2` address check of `H.c`) before jumping to `R`, which invokes this port with the same `calldata` ([§5.1](#51-components-and-addresses)).
10. `checkChange` (one `UpdateBlock` of `SEL_CONFIG` or `SEL_UPDATE_SPEND`): `X = (stagedSt, stagedPqRoot, INIT_HASH)`, `body = calldata` starting at the block's first byte for `len = min(7,254, remaining bytes)` (`7,254 = 227 + 2 * 2,288 + 98 + 2,353`, the longest valid block: `REPLACE` with `n = 4` and three `kind = 2` keys). `C` runs `applyUpdate` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)) from `(o, p) = openCurve(p)` in order: `CurveOpening`; `checkCommitment(st, o.c)` ([§5.4](#54-state-word)); both `CurveSig`s; `op`, `j`, `pqRoot`, `oldSalt`, `newSalt`, and `op` membership; `X`; `pqRoot == w1`; index domain. For `op = 4`, `C` stops after `require j == 0`. For `op in {1, 2, 3}`, `C` continues: block tail and `newKind`; non-zero key (`BadConfig`); `Duplicate` (including same-curve kinds); `updateNonce(st) < 2^16 - 1` (`Overflow`) and `un = updateNonce(st) + 1`; `d = wrap(CONFIG_TYPEHASH, un, op, j, subject, newSalt)` with `CALLER`; `currentPair(o, d)` on pre-state slots; for `REPLACE` and `ADD`, candidate signature on `d`; finally `X'` and `c'` with unchanged `pqRoot`. `C` verifies signatures with [§5.2](#52-key-types) backends over the per-kind effective messages of [§5.7](#57-signature-domains) (for `kind = 4`: `GlauxConfigVote` for each voter and `GlauxConfig` for the candidate, both under the `CALLER` domain); the account verifies no signatures for these blocks. Response (7 words): `un`, `op`, `j`, `subject`, `newSalt`, `c'`, `consumed` (first five words are `KeyChanged` ABI data and `consumed` is block length for `op in {1, 2, 3}`; for `op = 4`, response is `(0, 4, 0, 0, newSalt, 0, consumed)` where `consumed` is the prefix length through `newSalt`). Errors: `BadEncoding`, `BadConfig`, `Duplicate`, `Overflow`, `BadAuth` (for `op = 4`, only `BadEncoding` and `BadConfig`).

Account recomputation for port 10 (after receiving the 224 B response and before any side effect):

The account re-reads from the block's start using the curve-spend reader ([§7.1](spec-part-03.md#71-native-spending)): `CurveOpening`, `checkCommitment(st, o.c)`, and both `CurveSig`s, then reads `op`, `j`, `pqRoot`, `oldSalt`, and `newSalt` with the fixed-field reader. If `op` is outside `{1, 2, 3, 4}`, it reverts with `BadEncoding()` before branching. It checks `j` against the parsed values (else `BadState()`): `j < o.n` for `op = 1`; `o.n == 3 && j == 3` for `op = 2`; `o.n == 4 && j == 3` for `op = 3`; `j == 0` for `op = 4`. Starting from `h' = o.slotHashes` and `n' = o.n`: for `REPLACE` and `ADD`, it reads `newKind || newKey` and `CurveSig(newKind)`, sets `subject = slotHash(newKind, newKey)` and `h'[j] = subject` (with `n' = 4` for `ADD`); for `REMOVE`, `subject = 0`, `h'[3] = 0`, `n' = 3`. For `op in {1, 2, 3}`, after its own `Overflow` check, `un = updateNonce(st) + 1`, `X' = keccak256(0x11 || stagedPqRoot || newSalt)`, and `c' = keccak256(0x10 || n' || h'[0..n'-1] || X')`. The block ends at the account cursor (after `CurveSig(newKind)` for `REPLACE`/`ADD`, or after fixed fields for `REMOVE` and `op = 4` prefix). Word-for-word comparison against `C`'s response (else `BadState()`): `op`, `j`, and `newSalt` against parsed bytes; `consumed` against `endCursor - from`; for `op in {1, 2, 3}`, `un`, `subject`, and full 256-bit `c'` against recomputed values; for `op = 4`, `un == 0`, `subject == 0`, and `c' == 0`. For `op in {1, 2, 3}`, the account then emits `KeyChanged` with its own five values, followed for `op in {1, 2}` by `Discover(subject)` with its own recomputed `subject` ([§7.10](spec-part-03.md#710-errors-and-events)), and stages `withCommitment(st + (1 << 40), c')`, the parsed end cursor, and the unchanged root. For `op = 4`, it proceeds to ports 7 and 8 ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)) starting from the parsed prefix end. Derived size ranges are: `REPLACE` `418–7,254 B`, `ADD` `418–7,222 B`, `REMOVE` `365–4,901 B`, `op = 4` prefix `333–4,901 B`, always with `consumed <= len` (the `7,254 B` cap never alters any valid outcome).

Custody rule (MUST):

`C` is NEVER the sole source of any value written, emitted, or used to decide a write. Recomputation and comparison execute in the calling runtime inside the account frame immediately after `C` returns: in `GlauxCold` for ports 1, 2, and 4–10, and in `GlauxAccount` for port 3 (`GlauxAccount` receives no other return words from `C`). Before any write, event, or `CALL`, the account MUST: (a) re-read from its own `calldata` the bytes on which the value depends; (b) recompute the value; and (c) compare every word of `C`'s response against its own value or expected constant, reverting with `BadState()` on any discrepancy with zero side effects. Every word of every response is verified. The account uses only `GlauxCodec`, `GlauxCommit`, `GlauxDigest`, and `GlauxState` from the exact same source as `C`. Because `C` has already validated those immutable bytes with the same parsers, a canonical `C` never causes the account's re-read to fail (preserving error precedence in [§7](spec-part-03.md#7-operations)); if any re-read nevertheless reverts, it reverts with the parser or `checkCommitment` error and performs zero writes. `C` remains the sole predicate evaluator for format, quorum, and signatures; the account does not re-verify signatures or repeat `X`, `Duplicate`, uniqueness, or preservation checks (except the curve pair of `INIT_RESERVE`, verified directly by `R`).

Per-port custody recomputation summary:

- **Port 1:** From byte `5`, for each certificate `i = 1..k`: `CertOpening` (`HashOpening` if `MODE_PQ` clear in `st`, `PqOpening` if set), then `newKeyIds`; record `i` is `(pqEpoch_i + 1, newKeyIds_i)`; cursor advances by `15,778 + 7,889 * q_i` where `q_i` counts non-zero fingerprints in `newKeyIds_i` absent from all four positions of the opened vector ([§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)); `rootFinal = root(pqEpoch_k + 1, newKeyIds_k)` ([§5.3](#53-configuration-commitment)). With `HashOpening`, `stFinal = withCommitment(st, c')` using `X' = keccak256(0x11 || rootFinal || salt_k)` and `c' = keccak256(0x10 || n_k || slotHash_k || X')`; with `PqOpening`, `stFinal = st`. Compares `k` records, `rootFinal`, and full `stFinal`.
- **Port 2:** The `k` certificates as in port 1, always with `PqOpening`; `rootFinal` is the last certificate's root (or `sload(PQ_ROOT_SLOT)` when `k == 0`). With `t` at the end of the certificates, `module` is bytes `[t + 132, t + 152)` and `moduleCodeHash` is bytes `[t + 152, t + 184)`. Compares `k` records, `rootFinal`, `module`, and `moduleCodeHash`.
- **Port 3:** `validUntil` from bytes `[4, 9)`; `callsHash` of `Calls` from byte `15,919` using the curve-spend reader; `d = wrap(PQSPEND_TYPEHASH, sload(PQ_ROOT_SLOT), CHAINID, nonce(st), validUntil, callsHash)`. `I` recomputes and compares `d`, takes `LOCK`, executes `Calls` from byte `15,919`, and emits `Executed(d)` with its own `d`.
- **Port 4:** `nextEpoch = uint32(schemaWord >> 160) + 1`; `module = bytes[136, 156)`; `moduleCodeHash = bytes[156, 188)`. Compares all three words.
- **Port 5:** `destination = bytes[9, 29)`; `codeHash = bytes[29, 61)`; `n = bytes[5, 9)`. Compares `destination` and `codeHash`.
- **Ports 6, 8, and 9:** Response is the constant `1` (no computed values pass from `C`). For creation with `m >= 1`, `I` computes the root and commitment from `BirthSegment` before jumping to `R` for step 7. Only after that verification succeeds and control returns to `I` does `I` write those values and emit `Configured` and the birth `Discover` logs in step 8.
- **Port 7:** `PqOpeningOld` from body byte `0` (epoch and vector `V`), followed by `newKeyIds` `W` (128 B); `a` = count of `i` with `V[i] == 0` and `W[i] != 0`; `newEpoch = epoch + 1`; `pqRoot' = root(newEpoch, W)`. Compares `pqRoot'`, `newEpoch`, `W[0..3]`, and `consumed = 260 + 7,889 * a`.
- **Port 10:** `CurveOpening`, two `CurveSig`s, fixed fields, and (for `REPLACE`/`ADD`) candidate key and `CurveSig`. Recomputes `un`, `subject`, `h'`, `n'`, `X'`, `c'`, and block end; compares all seven words.

Fixed-offset fields (`validUntil`, `n`, `destination`, `codeHash`, `module`, `moduleCodeHash`) are read with `GlauxCodec` elementary readers. Frame `calldata` is immutable between calling `C` and consuming those fields.

Upgraded account copy:

A qualified upgrade module `A` MAY call `C` via `STATICCALL` from the account frame (`CALLER` equals the account), or supply its own PQ verification without depending on `C`. Point 5 and `classify` remain in the immutable core. `A` MUST qualify all fields on which the core relies after delegation, including `LOCK` preservation ([§5.10](#510-dispatch-and-standard-interfaces)); unmodified forwarded return values (including ERC-1271 and `validateUserOp`) obey the core forwarding contract.

### 5.7 Signature domains

The signature domain binds `chainId`, not necessarily a single network: two chains or forks sharing the same `chainId`, account address, and compatible state could accept the same spend. Cross-chain isolation requires distinct `chainId` values, including for ERC-1271 and `UserOperation`s sharing an `EntryPoint`.

The base digest of a family is `d_F = wrap_A(structHash)`, where `wrap_A(x) = keccak256(0x19 || 0x00 || A || x)`, `A` is the 20-byte account address, and `x` is `bytes32`. For every current curve vote by a seat of `kind` 1, 2, or 3, the sole digest passed to the signature backend of [§5.2](#52-key-types) is the slot vote:

`vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, bytes32(d_F), uint8(i), bytes32(h))))`

The inner preimage occupies four static ABI words: `i` is the voter's absolute index in `hdr`, and `h` is `slotHash(kind, key)` of the revealed key authenticated by `checkCommitment` on the pre-state opening. A seat of `kind = 4` signs neither `d_F` nor `vote_A`: it signs the readable EIP-712 struct of its role defined below, which carries the same `i` and `h`. Every path requiring two current curve votes MUST use `currentPair(o, d_F)` on its family base digest (never passing the bare base digest to two slots): `currentPair(o, d_F)` requires `i0 < i1`, distinct key materials, and valid signatures per `kind` over the effective vote message `voteMsg_A(kind_i, F, i, o.slotHashes[i])` for `i in {i0, i1}` (parser errors keep their precedence). For `kind = 4`, `currentPair` builds the family's vote struct from the same parsed values that enter `d_F`; no path derives a `kind = 4` message from `d_F`. This framing applies to `SPEND`, `CONFIG` (against intermediate state), `USEROP`, `MESSAGE`, and the two-curve upgrade authorization in [§8](spec-part-03.md#8-code-upgrades) when `m < 2`. `REPLACE` and `ADD` use the `CONFIG` struct for the candidate key's possession proof (base `d_CONFIG` for kinds 1–3; `eip712_A` of the same struct for `kind = 4`); `INIT_RESERVE` uses base `d_CONFIG` inside `PQRESERVEKEY` regardless of voter kinds; `REMOVE` requires only the two votes. `BIRTH` and PQ families define their own digests. The backend table in [§5.2](#52-key-types) applies once to the role's effective message. `Executed` on a curve spend emits base `d_SPEND` regardless of voter kinds.

| Family | Base `structHash` | `chainId` | Expiry | Signers (votes via `currentPair`) |
|---|---|---|---|---|
| Spend | `keccak256(abi.encode(SPEND_TYPEHASH, chainId, uint64 nonce, uint40 validUntil, callsHash))` | yes | yes | 2 curve keys |
| Call | `callHash = keccak256(abi.encode(CALL_TYPEHASH, to, value, minCallGas, keccak256(data)))`; `callsHash = keccak256(callHash_0 \|\| ... \|\| callHash_{count-1})`; shared with `PQSPEND`; `USEROP` binds bytes via `userOpHash` | — | — | — |
| UserOp | `keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, uint40 validUntil))` (`userOpHash` binds network, `EntryPoint`, account) | via `userOpHash` | yes | 2 curve keys |
| 1271 Message | `keccak256(abi.encode(MESSAGE_TYPEHASH, chainId, hash, uint40 validUntil))` | yes | yes | 2 curve keys |
| Configuration | `keccak256(abi.encode(CONFIG_TYPEHASH, uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt))`; `subject` = new `slotHash` (`REPLACE`/`ADD`), `0` (`REMOVE`), new `pqRoot` (`INIT_RESERVE`) | **no** | **no** | 2 current curve keys; `REPLACE`/`ADD` also candidate key signature; `REMOVE` no candidate; `INIT_RESERVE` also all addition proofs `ReserveProofs(A)` ([§5.6](#56-compact-calldata-format), [§5.7](#57-signature-domains)) |
| PQ Certificate | `keccak256(abi.encode(PQCERT_TYPEHASH, oldPqRoot, newPqRoot))` | **no** | **no** | 2 PQ keys |
| MIGRA | `keccak256(abi.encode(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash))` | **no** | **no** | 2 PQ keys |
| PQ Spend | `keccak256(abi.encode(PQSPEND_TYPEHASH, pqRoot, chainId, uint64 nonce, uint40 validUntil, callsHash))`; `pqRoot` = current root verified against `PQ_ROOT_SLOT` | yes | yes | 2 PQ keys |
| PQ Module | `keccak256(abi.encode(PQMODULE_TYPEHASH, pqRoot, uint32 moduleEpoch, module, moduleCodeHash))` | **no** | **no** | 2 PQ keys |
| Core Upgrade | `keccak256(abi.encode(UPGRADE_TYPEHASH, destination, codeHash, uint32(n), pqRoot, curveConfig))` | no | no | `pqRoot` is verified full anchor; if `m >= 2`, `curveConfig = bytes32(0)` and `PqPair` signs base; if `m < 2`, `curveConfig = o.c` of current verified `CurveOpening` and 2 curve keys vote via `currentPair` |
| Birth | `keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, bytes32 subject))`; `c` = full birth commitment, `index` = slot, `subject = slotHash[index]` | **no** | **no** | slot `index` key, one signature per slot |
| PQ Birth | `keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, uint8 index, bytes32 subject))`; `subject = keyId[index]` | no | no | each present fingerprint; `c` embeds initial root |
| New PQ Key in Cert | `keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldPqRoot, newPqRoot, uint8 index, bytes32 subject))`; `subject = newKeyId[index]` | no | no | each fingerprint absent from old vector |
| Reserve Addition | `keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot, newPqRoot, uint8 index, bytes32 keyId))`; `configDigest` is wrapped `CONFIG` digest | no | no | each addition in `A` under the reserve initialization rule |

For distinct ABI preimages, Keccak digest collision resistance rests on distinct typehash constants and canonical encoding; verification against the effective message follows [§5.2](#52-key-types). Votes inherit the replay properties of their base family (`CONFIG` is replayable across compatible copies sharing account, `updateNonce`, authorized parameters, and voting slots; `SPEND` and `MESSAGE` bind `chainId` and expiry; `USEROP` binds network and `EntryPoint` via `userOpHash` and expiry). `kind = 4` votes have exactly the same replay properties: their structs carry the same fields as the base family plus `voterIndex` and `voterSlotHash`, and the domain binds the account.

Declared typehash count: 20 (`AUTHORIZE_TYPEHASH` is removed; the five `kind = 4` vote typehashes are added). The typehash strings below MUST match character for character. For `BIRTHPQ`, `PQCERTKEY`, and `PQRESERVEKEY`, structural field binding holds conditionally on fixed encoding, distinct typehashes, and standard hash/domain-separation assumptions, while concrete cryptographic qualification (including composition with final verifiers and key-independence proofs) remains pending ([§11.2](spec-part-04.md#112-signature-validators)).

```text
VOTE_TYPEHASH         = keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
SPEND_TYPEHASH        = keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
CALL_TYPEHASH         = keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
USEROP_TYPEHASH       = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)")
MESSAGE_TYPEHASH      = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)")
CONFIG_TYPEHASH       = keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)")
PQCERT_TYPEHASH       = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)")
MIGRA_TYPEHASH        = keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)")
PQSPEND_TYPEHASH      = keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
PQMODULE_TYPEHASH     = keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)")
UPGRADE_TYPEHASH      = keccak256("GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)")
BIRTH_TYPEHASH        = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
BIRTHPQ_TYPEHASH      = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")          // structural binding via fixed ABI layout; concrete qualification pending
PQCERTKEY_TYPEHASH    = keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)") // structural binding via fixed ABI layout; concrete qualification pending
PQRESERVEKEY_TYPEHASH = keccak256("GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)") // structural binding via fixed ABI layout; concrete qualification pending
CONFIG_VOTE_TYPEHASH         = keccak256("GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)")
                             // 0x308c1621ac6540424bbe0556029e17580e7a5f79d7b14db51c7a46135b7b1124
RESERVE_CONFIG_VOTE_TYPEHASH = keccak256("GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)")
                             // 0x82f8d2031ba97f8480e5af73ca9ea65f12ecc3e63de16a7afd24079b1e35feec
SPEND_VOTE_TYPEHASH          = keccak256("GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)")
                             // 0xbe80396576c65f0a937fdfdac0e06170da3e306fc77396d31d3e1d0f062d9d7d
USEROP_VOTE_TYPEHASH         = keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)")
                             // 0xdf352cc7244650c110b9fe21b48637320f5a54d1541285ff930496f5e246793e
MESSAGE_VOTE_TYPEHASH        = keccak256("GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)")
                             // 0xbb91af2333443f3569fc28555ab5ca159836087bd70251b24d74dce3cd4f406e
```

The five `*_VOTE_TYPEHASH` constants are used only by `kind = 4` voters ([§5.2](#52-key-types)); the hexadecimal values above are normative and MUST equal `keccak256` of the quoted type strings. `DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,address verifyingContract)")` is the EIP-712 domain type and is not counted among the 20 operational typehashes.

Every PQ family binds `pqRoot`: `PQCERT` binds old and new roots, while `MIGRA`, `PQSPEND`, and `PQMODULE` bind the current root verified against `PQ_ROOT_SLOT`. Delivering a PQ certificate first therefore causes any `PQSPEND` submitted with its stale `PqOpening` (even with an otherwise valid payload and unexpired `validUntil`) to fail the root comparison with `BadConfig()` before signature verification; supplying the current `PqOpening` with old votes that fail verification reaches `BadAuth()` ([§11.3](spec-part-04.md#113-state-transitions)). Note that `GlauxConstants` defines 19 of the 20 operational typehashes listed above (all except `UPGRADE_TYPEHASH`, which belongs to the future [§8](spec-part-03.md#8-code-upgrades) design and is absent from current bytecode, and including `PQRESERVEKEY_TYPEHASH` and the five `kind = 4` vote typehashes) plus `DOMAIN_TYPEHASH`. `GlauxConstants` defines no `AUTHORIZE_TYPEHASH`.

#### Readable EIP-712 messages for `kind = 4` (`SECP256K1_EIP712`)

A `kind = 4` seat signs, through a standard EIP-712 typed-data request, a flat struct whose fields are the operation's own parameters. No `GlauxAuthorize(bytes32 digest)` envelope and no `GlauxVote` envelope exists for `kind = 4`; a wallet therefore displays every signed field rather than an opaque digest. Kinds 1, 2, and 3 are unchanged: they sign `vote_A(d_F, i, h)` as voters and the wrapped base digest (`0x19 || 0x00 || A || structHash`) as candidates or birth seats.

Domain (unchanged):

```text
domainSeparator(A) = keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Glaux"), keccak256("1"), A))
                     // EIP712Domain(string name,string version,address verifyingContract); NO chainId
eip712_A(s)        = keccak256(0x19 || 0x01 || domainSeparator(A) || s)     // A = account (CALLER inside C)
```

The domain omits `chainId` so that `CONFIG` and `BIRTH` signatures remain deliverable on every network, including networks launched later. Chain-bound families carry `chainId` inside the struct (`SPEND`, `MESSAGE`) or inside `userOpHash` (`USEROP`). A signature produced under any other domain (including one with a `chainId` field, a different `name`, `version`, or `verifyingContract`) fails with `BadAuth()`.

Effective message per role (`ecrecover` in [§5.2](#52-key-types) runs over `eip712_A(structHash)` exactly once, with no further wrapping):

| Role | Path | Flat struct signed by `kind = 4` | `structHash` |
|---|---|---|---|
| Birth seat `j` | `SEL_INIT` / `initialize` step 6 ([§5.8](#58-atomic-creation-with-full-proofs)) | `GlauxBirth(bytes32 config,uint8 index,bytes32 subject)` (reuses `BIRTH_TYPEHASH`) | `keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8(j), slotHash[j]))` |
| `CONFIG` candidate | `REPLACE`, `ADD` | `GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)` (reuses `CONFIG_TYPEHASH`) | `keccak256(abi.encode(CONFIG_TYPEHASH, un, op, j, subject, newSalt))` |
| `CONFIG` voter `i` | `REPLACE`, `ADD`, `REMOVE` (`op in {1, 2, 3}`) | `GlauxConfigVote(...)` | `keccak256(abi.encode(CONFIG_VOTE_TYPEHASH, un, op, j, subject, newSalt, uint8(i), h))` |
| `INIT_RESERVE` voter `i` | `op == 4` | `GlauxReserveConfigVote(...)` | `keccak256(abi.encode(RESERVE_CONFIG_VOTE_TYPEHASH, un, oldPqRoot, uint32(newPqEpoch), keccak256(abi.encodePacked(newKeyIds[0], newKeyIds[1], newKeyIds[2], newKeyIds[3])), newSalt, uint8(i), h))` |
| `SPEND` voter `i` | `SEL_SPEND`, final spend of `SEL_UPDATE_SPEND` | `GlauxSpendVote(...)` | `keccak256(abi.encode(SPEND_VOTE_TYPEHASH, chainId, uint64(nonce), uint40(validUntil), callsHash, uint8(i), h))` |
| `USEROP` voter `i` | ERC-4337 `validateUserOp` (`decodeValidation` mode 1) | `GlauxUserOpVote(...)` | `keccak256(abi.encode(USEROP_VOTE_TYPEHASH, userOpHash, uint40(validUntil), uint8(i), h))` |
| `MESSAGE` voter `i` | ERC-1271 `isValidSignature` (`decodeValidation` mode 2) | `GlauxMessageVote(...)` | `keccak256(abi.encode(MESSAGE_VOTE_TYPEHASH, chainId, hash, uint40(validUntil), uint8(i), h))` |

In every voter row, `voterIndex = i` is the voter's absolute index in `hdr` and `voterSlotHash = h = slotHash(4, key)` of the voter's revealed pre-state key, exactly as in `vote_A`. All other fields take the values that enter the family base digest `d_F` (same `un`, `op`, `j`, `subject`, `newSalt`, `chainId`, `nonce`, `validUntil`, `callsHash`, `userOpHash`, `hash`). Summarizing:

```text
voteMsg_A(kind, F, i, h) = kind == 4 ? eip712_A(voteStruct_F(i, h)) : vote_A(d_F, i, h)
proofMsg_A(kind, s)      = kind == 4 ? eip712_A(s)                  : wrap_A(s)      // birth and CONFIG candidate
```

Rules (MUST):

- **Encoding:** Every struct is flat (no referenced struct types), so `encodeType` is the quoted type string itself. Atomic fields are ABI-encoded as single 32-byte words, as in `abi.encode`. Per the EIP-712 `encodeData` rule for fixed-size arrays, `bytes32[4] newKeyIds` is encoded as the single word `keccak256(newKeyIds[0] || newKeyIds[1] || newKeyIds[2] || newKeyIds[3])` (`keccak256(abi.encodePacked(newKeyIds))`), never as four inline words.
- **`INIT_RESERVE` fields:** `oldPqRoot` is the staged `PQ_ROOT_SLOT` value before the `INIT_RESERVE` block is applied (the block's `pqRoot` field, equal to `currentPqRoot` in [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery), including inside a `SEL_UPDATE_SPEND` batch); `newPqEpoch` is `P.epoch + 1`; `newKeyIds` is `W`. `op = 4` and `index = 0` are fixed by the typehash and are not repeated. The struct determines `subject = root(newPqEpoch, newKeyIds)` of `d_CONFIG` and additionally binds `oldPqRoot`. `PQRESERVEKEY` proofs ([§6.2](#62-reserve-vector-and-epoch)) continue to sign the wrapped `CONFIG` digest `d_CONFIG` unchanged, whatever the voter kinds.
- **Candidate vs. voter separation:** The `CONFIG` candidate signs `GlauxConfig` (no voter fields) and each `CONFIG` voter signs `GlauxConfigVote`; distinct typehashes separate the two roles, including when a seat replaces itself with its own key. A candidate signature presented as a vote, or a vote presented as a candidate proof, fails with `BadAuth()`.
- **Seat binding:** Swapping `voterIndex` or `voterSlotHash` between the two voters, or reusing one voter's signature at another seat, fails with `BadAuth()`.
- **No blind downgrade:** A `kind = 4` signature over `GlauxAuthorize(bytes32 digest)` of any digest (`d_F`, `vote_A`, `d_CONFIG`, or the birth digest), or over `eip712_A` of a `GlauxVote` struct, fails with `BadAuth()` on every path; ERC-4337 validation returns `1` and ERC-1271 returns `0xffffffff` without reverting ([§7.2](spec-part-03.md#72-erc-4337-spending), [§7.3](spec-part-03.md#73-message-signatures)).
- **Kind separation:** A `kind = 3` seat verifies raw `ecrecover` over `vote_A` or the wrapped digest, and a `kind = 4` seat verifies only `eip712_A` of its role's struct; a signature produced for one kind presented under the sibling kind with the same address fails with `BadAuth()`.
- **Upgrade authorization:** The future [§8](spec-part-03.md#8-code-upgrades) two-curve upgrade authorization (`m < 2`, absent from current bytecode) has no `kind = 4` vote struct in this specification. Before that design is qualified, it MUST define a flat readable `kind = 4` vote struct binding every `UPGRADE` field plus `voterIndex` and `voterSlotHash`; it MUST NOT reintroduce a `GlauxAuthorize` or `GlauxVote` envelope for `kind = 4`.
- **Readability limit:** Field-level display does not reveal the preimages of hash-valued fields (`callsHash`, `subject`, `userOpHash`, `hash`, `voterSlotHash`, `newKeyIds`). Readable typed data narrows, but does not close, the human-intent and signer-display assumptions of [§10.5](spec-part-04.md#105-client-and-contract-obligations).

Birth family:

Each slot `j` in the birth configuration signs its birth struct `keccak256(abi.encode(BIRTH_TYPEHASH, c, j, slotHash[j]))` once with its own key and `kind` ([§5.2](#52-key-types)), using `account = create2Address(c)`: kinds 1–3 sign `wrap(BIRTH_TYPEHASH, c, j, slotHash[j])`, and `kind = 4` signs `eip712_A` of the same `GlauxBirth` struct. The digest binds both the slot's key and the entire `c`, so any different configuration, slot index, or key changes the digest. Like configuration families, `BIRTH` omits `chainId` and expiry so the same proofs remain valid for creation on any chain, including future chains. Birth proofs authorize no asset transfers, configuration updates, or PQ actions; `initialize` verifies them and does not store them.

Why some families omit `chainId` and expiry:

Configuration and PQ management messages are signed once and delivered across every chain, including chains launched later; an expiry would block delivery to chains not yet reached. Spending operations carry an expiry because a relayer holding a signed spend could otherwise choose an arbitrary execution time; `validUntil == 0` is always rejected.

### 5.8 Atomic creation with full proofs

Creation follows the `CREATE2` address formula in [§5.1](#51-components-and-addresses); submitter, proofs, and gas payment never enter the `CREATE2` preimage. Accepted creation verifies a `HashOpening` with `n in {3, 4}`, `m in {0, 1, 2, 3, 4}`, `pqEpoch = 0` when `m == 0` and `pqEpoch = 1` otherwise, and all non-zero fingerprints distinct. No ordinary slot may remain an unproved opaque hash or placeholder. The PQ vector retains four positions independent of `n`, with zero positions carrying no proof. Birth `salt` MUST be zero ([§5.3](#53-configuration-commitment)), making the opening deterministically recomputable from public keys and fingerprints alone.

Additional grammar ([§5.6](#56-compact-calldata-format)):

- `BirthCurveProofs`: exactly `n` elements in slot order, each `kind(1) || key || CurveSig(kind)`.
- `BirthPqProofs`: one `PqSig` per non-zero PQ position in strictly increasing index order; no count byte transmitted.
- `BirthSegment = HashOpening || BirthCurveProofs || BirthPqProofs`.
- `GlauxEntry` input: `c(32) || birthLen(2) || BirthSegment(birthLen) || accountCallData`.

Lengths are exact big-endian integers without padding; truncation, missing or extra proofs, non-increasing indices, or a proof targeting a zero position revert with `BadEncoding()`. `birthLen == 0` is permitted only when the account is already `ANCHORED`. `BirthSegment` byte size (excluding the `GlauxEntry` prefix and any first operation; derived byte count, not a measured gas cost) ranges from `516 B` (`n = 3`, `kind` 3/4, `m = 0`, derived as `261 + 3 * 85`) to `41,261 B` (`n = 4`, max-length `kind = 2`, `m = 4`, derived as `293 + 4 * 2,353 + 4 * 7,889`), always `< 2^16`.

Factory format (producer obligation, not enforced by `GlauxEntry`):

- Callers building ERC-4337 `initCode` or ERC-6492 `factoryCalldata` MUST terminate immediately after `BirthSegment`, with empty `accountCallData`.
- `GlauxEntry` has a single `payable` fallback and does not inspect `msg.sender` (no `senderCreator` restriction, no extra selectors, permissions, or ABI functions). It applies the exact `GlauxEntry` grammar in all contexts and forwards any bytes after `BirthSegment` as `accountCallData`. No security property relies on rejecting trailing bytes: any forwarded `CALL` executes identically to a direct native call and requires its own current authorization. When trailing bytes are present, `GlauxEntry` returns the account's `returndata` unchanged rather than `abi.encode(acct)`, so an `initCode` with trailing bytes is not a valid factory payload and `EntryPoint v0.7` rejects it with a sender-creation `FailedOp` (specific `AA13`/`AA14` error code behavior on `EntryPoint v0.7` remains unverified; see [§11.1](spec-part-04.md#111-calldata-parser)).
- Native creation forwards `accountCallData` in a single `CALL` with full `msg.value`.

Birth signature families ([§5.7](#57-signature-domains)):

For slot `j`, `structHash = keccak256(abi.encode(TYPEHASH, H.c, uint8(j), subject))`, where `subject` is `slotHash[j]` for ordinary curve proofs (`BIRTH_TYPEHASH`) and `keyId[j]` for PQ proofs (`BIRTHPQ_TYPEHASH`), wrapped with `account = address(this)` without `chainId` or expiry (`wrap_A` for PQ proofs and curve kinds 1–3; `eip712_A` of the same `GlauxBirth` struct for `kind = 4`, [§5.7](#57-signature-domains)). Each proof binds the entire configuration via `c`, its slot index, and its family, and authorizes no spend, certificate, `MIGRA`, module, or ERC-1271 message. Domain qualification and cross-path signature-independence obligations remain mandatory ([§10.2](spec-part-04.md#102-guarantees)).

`initialize` MUST execute in exact order:

1. Require `sload(STATE_SLOT) == 0`, else `BadState()`.
2. Decode the entire `BirthSegment` and require exact consumption of `calldata[4:]`, else `BadEncoding()`.
3. Require `H.salt == 0`, `H.pqEpoch == (m == 0 ? 0 : 1)`, and all non-zero `H.keyIds` distinct, else `BadConfig()`. (Non-canonical vector/epoch pairing is already `BadEncoding()` at step 2.)
4. Reconstruct `H.c` and require `create2Address(H.c) == address(this)`, else `BadConfig()`.
5. For each slot `j = 0..H.n-1`: for `kind` 3/4 require non-zero address (`BadConfig()`), then require `slotHash(kind, key) == H.slotHashes[j]` (`BadConfig()`). After this loop, compare all pairs `j < k < H.n`: identical P-256 point or secp256k1 address in distinct slots (including across same-curve kinds) reverts with `Duplicate()`. No numerical ordering of keys is implied. Malformed lengths or `kind` values already failed at step 2; cryptographically malformed coordinates or scalars fail with `BadAuth()` at step 6.
6. Verify each ordinary curve proof against its effective birth message using [§5.2](#52-key-types) semantics (the wrapped `BIRTH_TYPEHASH` digest for kinds 1–3; the EIP-712 digest of the same `GlauxBirth` struct for `kind = 4`, [§5.7](#57-signature-domains)), else `BadAuth()`.
7. For each non-zero fingerprint in increasing index order, verify `keccak256(pk) == H.keyIds[j]` (`BadAuth()`) and verify the Pure SLH-DSA-SHA2-128s signature (empty context, exact 32 B message) on the wrapped `BIRTHPQ_TYPEHASH` digest, else `BadAuth()`. Missing backend, revert, or non-32-byte / non-1 response never succeeds: verifier infrastructure failure reverts with `BadState()`, while a semantically invalid signature reverts with `BadAuth()`. Out-of-gas across the whole transaction fails with no state changes.
8. Only after all checks pass, write `PQ_ROOT_SLOT = H.pqRoot`, write `STATE_SLOT = withCommitment(ANCHORED, H.c)`, emit `Configured(H.n, padded(H.slotHashes), H.pqEpoch, H.keyIds, H.salt)`, and immediately afterward emit `Discover(H.slotHashes[i])` for `i = 0..H.n-1` in ascending slot order, each as `LOG2(0, 0, DISCOVER_TOPIC, H.slotHashes[i])` ([§7.10](spec-part-03.md#710-errors-and-events)). Exactly `H.n` `Discover` logs are emitted (`3` for `n = 3`, `4` for `n = 4`); the zero word `padded(H.slotHashes)[3]` of an `n = 3` birth emits none.

Verifier bytecode and dependencies MUST match the canonical lock on each qualified network; no external positive proof or RPC read substitutes for steps 1–8. Under the split immutable core, `GlauxAccount` embeds no SLH driver: when `m >= 1`, at step 7 `GlauxAccount` jumps via `DELEGATECALL` to `GlauxCold` ([§5.1](#51-components-and-addresses)), which makes a single `STATICCALL` to `GlauxChecks` (`checkBirthProofs`, [§5.6](#56-compact-calldata-format)) after steps 1–6 and before step 8, preserving exact step order and error precedence. When `m == 0`, step 7 is empty and `initialize` touches neither `GlauxCold` nor `GlauxChecks`. `GlauxAccount` retains all of step 2 (including `BirthPqProofs` parsing), so grammar validation always precedes steps 3–6; step 8 writes and event emission (`Configured` and the `H.n` `Discover` logs) remain in `GlauxAccount`.

```text
initialize():
  // 1
  require sload(STATE_SLOT) == 0 else BadState
  // 2: exact byte grammar, including epoch/vector canonicality
  (H, C, Q) = decodeBirthSegment(calldata[4:]) using GlauxCodec
  require consumed == calldatasize - 4 else BadEncoding
  // 3
  m = countNonzero(H.keyIds)
  require H.salt == 0 && H.pqEpoch == (m == 0 ? 0 : 1) else BadConfig
  require distinctNonzero(H.keyIds) else BadConfig
  // 4
  require create2Address(H.c) == address(this) else BadConfig
  // 5: finish all openings before pairwise duplicates, then signatures
  for j in 0..H.n-1:
    if C[j].kind in {3,4}: require C[j].key != address(0) else BadConfig
    require slotHash(C[j].kind, C[j].key) == H.slotHashes[j] else BadConfig
  for each pair j < k < H.n:
    require !sameMaterial(C[j], C[k]) else Duplicate
  // 6: malformed cryptographic material is BadAuth, not a second parser
  for j in 0..H.n-1:
    s = keccak256(abi.encode(BIRTH_TYPEHASH, H.c, uint8(j), H.slotHashes[j]))
    e = C[j].kind == 4 ? eip712(s) : wrap(s)            // §5.7; no GlauxAuthorize envelope
    require verify(C[j].kind, C[j].key, e, C[j].signature) else BadAuth
  // 7: complete 128s proofs; verify every non-zero fingerprint
  for j in increasing nonzero positions of H.keyIds:
    require Q[j].index == j else BadEncoding // grammar also checked in step 2
    require keccak256(Q[j].pk) == H.keyIds[j] else BadAuth
    d = wrap(BIRTHPQ_TYPEHASH, H.c, uint8(j), H.keyIds[j]) // concrete qualification pending
    require slhVerify(Q[j].pk, d, Q[j].sig) else BadAuth // backend unavailable/malformed/revert: BadState
  // 8
  sstore(PQ_ROOT_SLOT, H.pqRoot)
  sstore(STATE_SLOT, withCommitment(ANCHORED, H.c))
  emit Configured(H.n, padded(H.slotHashes), H.pqEpoch, H.keyIds, H.salt)
  for i in 0..H.n-1:                                   // ascending; no log for padded zero slot 3 when n = 3
    emit Discover(H.slotHashes[i])                     // LOG2(0, 0, DISCOVER_TOPIC, H.slotHashes[i]), §7.10

entryFallback() payable:
  parse c(32), birthLen(2), segment(birthLen) using the exact Entry grammar
  require complete prefix else BadEncoding
  acct = create2Address(c)
  if birthLen != 0:
    H = decode complete BirthSegment(segment) using GlauxCodec; require exact consumption else BadEncoding
    require H.c == c else BadConfig // before any signature check
  if acct.code.length == 0:
    require birthLen != 0 else BadEncoding
    NICK.call(c || cloneInitCode(IMPL)); bubble revert
    require acct.code.length != 0 else BadState
  if (acct.state() & ANCHORED) == 0:
    require birthLen != 0 else BadEncoding
    call acct with data=SEL_INIT || segment, value=0; bubble revert // steps 1-8, same order/errors
  // already ANCHORED: grammar and H.c == c checked above; no birth signature recheck, no authority rewrite
  if no accountCallData remains:
    if msg.value != 0: call acct with value=msg.value, data=emptyBytes; bubble revert
    return abi.encode(acct)
  r = call acct with value=msg.value, data=accountCallData; bubble revert
  return r unchanged // single forwarding CALL
```

`GlauxEntry` MUST deploy the clone if absent and invoke `initialize` if `ANCHORED` is clear in the same transaction that executes any first operation, checking `c` and segment length before any signature verification. If creation or the forwarded `CALL` fails, `GlauxEntry` MUST propagate the revert, rolling back all effects of that transaction. On an already `ANCHORED` account, a non-empty segment MUST pass full grammar validation and `H.c == c` without re-verifying birth signatures or altering authority, while any first operation still requires its own current authorization. `GlauxEntry` MUST NOT require a zero initial balance: funds already at the counterfactual address are unaffected by creation and not rolled back. When `accountCallData` is empty, `GlauxEntry` credits `msg.value` (if non-zero) and returns `abi.encode(acct)`.

A third party may deploy a bare clone via the deterministic deployment factory at `NICK` without calling `initialize`. Such a bare clone is neither an operational account nor a registered reserve; full native creation via `GlauxEntry` remains available on it without waiving any proof. With `EntryPoint v0.7`, `initCode` initializes before validation only when the clone does not yet exist; on an already-deployed clone, non-empty `initCode` reverts with `AA10`. When `m == 0`, full creation can still complete inside `validateUserOp` ([§7.2](spec-part-03.md#72-erc-4337-spending)) or natively via `GlauxEntry`. No ERC-4337 batch validates in the zero state without full creation. On native creation, a transaction submitter is required ([§10.4](spec-part-04.md#104-limits-and-qualification-gates)); no mandatory relayer service is introduced. ERC-6492 simulates full creation without persisting `ANCHORED`.

**ERC-4337 mempool admission limit:**

Account creation with `m >= 1` is NOT admissible to the canonical ERC-4337 mempool under ERC-7562 limits `LIM-010` (`MAX_USEROP_SIZE = 8,192 B`) and `LIM-060` (`MAX_VERIFICATION_GAS = 500,000`). A single `PqPair` already occupies `15,778 B`, and even one observed verification in the reference `GlauxSlhVerifier` corpus benchmark consumes at least `812,127` gas before parsing or ordinary authorizations. The verification gas cap alone therefore excludes `m == 1`. The size of one `PqSig` alone does not establish whether the complete `UserOperation` exceeds `8,192 B`. Consequently, creation with `m >= 1` uses the native transaction path via `GlauxEntry` inside the first send (with no ERC-4337 validation repair after `AA10` and no USDC paymaster at creation). For `m == 0`, full `UserOperation` behavior across key kinds, lengths, backends, self-call, and tracer remains unverified pending testing ([§11.3-bis](spec-part-04.md#113-bis-reserve-and-wrapper-qualification)); EVM simulation alone does not prove mempool admission, and private bundler submission neither lowers gas nor guarantees availability.

**Declared deviation from ERC-4337 Final ("Factory contracts"):**

`GlauxEntry` intentionally does NOT restrict callers to `senderCreator`. Targeting `EntryPoint v0.7` (with its internal getter and open `SenderCreator`), enforcing `senderCreator` would not stop front-running while breaking native creation and ERC-6492 simulation, and the bare clone via the deterministic deployment factory at `NICK` is likewise permissionless. Because a `UserOperation` signature covers `initCode`, front-running creation causes the original `UserOperation` to fail with `AA10`:

- If the front-runner deployed and anchored the clone via `GlauxEntry`, the client verifies the matching `c`, clears `initCode`, and re-signs the `UserOperation` with an ordinary signature (available for `m == 0`; for `m >= 1`, creation is native via `GlauxEntry`).
- If the front-runner deployed only a bare clone via the deterministic deployment factory at `NICK` (zero state), the `m == 0` recovery clears `initCode` and attaches `BirthSegment` to `op.signature` ([§7.2](spec-part-03.md#72-erc-4337-spending)), or completes creation natively via `GlauxEntry`.
- At most one re-signed `UserOperation` per account per chain can be forced under griefing when creating via `initCode`: the attacker pays gas, alters no authority, and obtains no funds. Pre-initializing the same `initialize` call does not invalidate the suffix variant because a redundant `BirthSegment` is tolerated on an already-anchored account ([§7.2](spec-part-03.md#72-erc-4337-spending), this case MUST be tested under [§11.3](spec-part-04.md#113-state-transitions)).

`INIT_RESERVE` (`op = 4`) is permitted solely under the reserve initialization rule ([§6.2](#62-reserve-vector-and-epoch), [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)): from `m < 2`, strict additions into empty slots only (no removals, replacements, or moves), resulting in at least one fingerprint, all distinct, signed by two current curve keys plus final `ReserveProofs` for every added fingerprint ([§5.6](#56-compact-calldata-format)); its cost is accounted separately from creation ([§6.6](#66-post-quantum-cost-references)). From `m >= 2`, even pure additions require a PQ certificate; losing PQ keys never re-opens `op = 4`.

Creation gas is paid by the user with no project sponsor or paymaster; client-side pre-funding safeguards and pre-birth loss exposure remain as declared in [§10.4](spec-part-04.md#104-limits-and-qualification-gates) and [§10.5](spec-part-04.md#105-client-and-contract-obligations). Full creation gas across all key kinds, maximum WebAuthn lengths, hardware targets, and inclusion conditions remain unmeasured and unverified. Whether creation requires only one confirmation on each hardware target also remains unverified. Specifically:

- Costs for initializing both storage slots (`STATE_SLOT` and `PQ_ROOT_SLOT`), added calldata, emitting `Configured`, and emitting the `n` `Discover` logs (`LOG2` with zero data bytes, `1,125` gas each before stack operations, `derived` from the opcode schedule: `3,375` gas for `n = 3` and `4,500` gas for `n = 4`) are **unmeasured**, and MUST be measured on the qualified build alongside EOA and Safe comparators ([§4.3](spec-part-01.md#43-continuous-integration-measurements), [§4.6](spec-part-01.md#46-derived-design-deltas)), including the zero-root case. The derived first-year Ethereum profile includes full creation: `5,573,307 + m × 948,411` gas plus unknown residual `U`, against `3,667,980` gas for the EOA comparator. At `U = 0`, the ratios are `1.78×` for `m = 1` and `2.04×` for `m = 2`.
- When `accountCallData` is non-empty, only a single forwarding `CALL` with `value = msg.value` (for both zero and positive values) occurs, with no separate crediting call.
- Ordinary creation proofs add a derived model estimate ([§4.6](spec-part-01.md#46-derived-design-deltas)) ranging from `14,932` gas (`n = 3`, three `kind = 3` keys) to `49,761` gas (`n = 3`, three typical `kind = 2` keys), up to `66,401` gas (`n = 4`, four typical `kind = 2` keys) including duplicate checks and forwarding, and up to `207,768` gas at maximum `kind = 2` lengths (**unmeasured**; covers ordinary proofs only and does not qualify total creation cost, PQ proofs, or wrapper self-calls).

### 5.9 Receiving assets

- **Empty calldata:** the clone returns immediately without a `DELEGATECALL` (`transfer()` and `send()` at 2,300 gas succeed). Any `callvalue` is accepted.
- **Hooks:** `onERC721Received` returns `0x150b7a02`; `onERC1155Received` returns `0xf23a6e61`; `onERC1155BatchReceived` returns `0xbc197c81`; `tokensReceived` (`0x0023de29`) is empty and `pure` and is not advertised; `supportsInterface` returns `true` for `0x01ffc9a7`, `0x150b7a02`, and `0x4e2312e0`. Hooks MUST NOT read `LOCK` and MUST NOT write state. Value acceptance obeys [§5.10](#510-dispatch-and-standard-interfaces), subject only to `pure`/`view` ABI constraints.
- **Non-empty calldata without a known selector (including 1–3 byte calldata):** the same rule applies at every `callvalue`. If `LOCK` or `UPGRADED` is set, or `ANCHORED` or `MODE_PQ` is clear, the account reverts with `NoModule()` before reading `MODULE_SLOT` or `MODULE_HASH_SLOT`; otherwise it forwards to a valid module after `MIGRA` ([§6.5](#65-spending-after-migra)) with the call's `callvalue`, reverting with `NoModule()` if no admissible module is installed. Value attached to unknown calldata is therefore never credited without a module: the revert returns it to the sender. Plain value transfers use empty calldata.
- ERC-1820 registration MUST NOT occur on any path.

### 5.10 Dispatch and standard interfaces

`decodeValidation(uint8,bytes,bytes,bytes32)` is `view` and publicly callable: it returns three static `uint256` words or reverts, with zero writes, events, or value transfers, and authorizes no operation. No wrapper path trusts caller-supplied decode results: wrappers acquire the result via self-call in the same transaction. Reverting parsers and checks remain inside the decoder (with the explicit exception of non-static creation via `SEL_INIT` in [§7.2](spec-part-03.md#72-erc-4337-spending)), preserving the reverting `GlauxCodec` interface ([§5.6](#56-compact-calldata-format)). Under the split immutable core, `decodeValidation` runs entirely inside `GlauxAccount` using compiled curve parsers and never calls `GlauxChecks` in modes `0`, `1`, and `2`, while PQ parsers reside in `GlauxChecks` with the same reverting interface ([§5.6](#56-compact-calldata-format)).

- **Public ABI functions (exact closed set of 12):** `validateUserOp`, `isValidSignature`, `supportsInterface`, `onERC721Received`, `onERC1155Received`, `onERC1155BatchReceived`, `tokensReceived`, `state()`, `module()`, `initHash()`, `pqRoot()` (returning the full `PQ_ROOT_SLOT` word), and `decodeValidation(uint8,bytes,bytes,bytes32) view returns (uint256,uint256,uint256)`. Everything else enters through `fallback` in compact format.
- **Value acceptance:** No account entry point introduces a guard rejecting `callvalue > 0`. Incoming value is credited upon entry while preserving exact operation semantics: digests, signatures, parsing, state checks, authorization, and signed `Calls` values do not change. This applies to ABI entry points and all compact `SEL_*` operations in [§5.6](#56-compact-calldata-format) (including `initialize` and `execute4337WithCallGas`), across self-calls and when `UPGRADED` is set. The sole rejections of `callvalue > 0` are those inherent to `STATICCALL` and the ABI `view`/`pure` or nonpayable functions: the closed `view` set (`supportsInterface`, `state()`, `module()`, `initHash()`, `pqRoot()`, `decodeValidation`), nonpayable `isValidSignature` ([§7.3](spec-part-03.md#73-message-signatures)), and `pure` `tokensReceived`, which revert before any writes or events when called with `callvalue > 0`. `isValidSignature` preserves selector `0x1626ba7e`, arguments, and return format; on an upgraded copy, the core forwards it directly to `A` via `DELEGATECALL` ([§7.3](spec-part-03.md#73-message-signatures), [§8.1](spec-part-03.md#81-upgrade-requirements)), and after `MIGRA` on an un-upgraded copy, it forwards it to the admissible `MODULE_SLOT` module under the standard-interface routing below. All other ABI entry points, including the three token receiver hooks, accept value; malformed or unauthorized operations preserve their own revert, rolling back any value credit. Unknown-selector calldata follows [§5.9](#59-receiving-assets). No global value guard is added.
- **Empty calldata in clone vs implementation:** The immediate return for empty calldata described in [§5.9](#59-receiving-assets) is executed by the clone. If an already-executing module delegates directly to the implementation (`GlauxAccount`) with empty calldata, or a call reaches the implementation or an EIP-7702 delegated account directly with empty calldata, the state guards of [§5.10](#510-dispatch-and-standard-interfaces) and the per-frame checks apply at every `callvalue`: `fallback` has no early return on positive `callvalue`.
- **Dispatch order in `fallback`:** `SEL_SPEND` MUST be checked first, followed by `SEL_UPDATE_SPEND`, followed by the remaining selectors. After exhausting known selectors, the base `fallback` forwarding branch ([§5.9](#59-receiving-assets), [§6.5](#65-spending-after-migra)) executes in this exact order:

```text
st = sload(STATE_SLOT)                                       // any callvalue
if (st & (ANCHORED | LOCK | MODE_PQ | UPGRADED)) != (ANCHORED | MODE_PQ): revert NoModule()
w = sload(MODULE_SLOT); m = address(low160(w))
if m == 0 or m.code.length == 0: revert NoModule()
h = sload(MODULE_HASH_SLOT)
if extcodehash(m) != h: revert NoModule()
if EXTCODECOPY(m, 0, 0, 3) == 0xef0100: revert NoModule()   // EIP-7702 delegation designator
DELEGATECALL(m, calldata)  // callvalue inherited
// mask check, then the core-slot transition check against (st, w, h) below; either fails with BadState
// otherwise propagates outcome and returndata unmodified
```

- **Module admissibility (MUST):** A module `m` read from `MODULE_SLOT` is admissible if and only if all four of the following conditions hold. They are evaluated in this order at call time, on every forwarding attempt:
  1. `m != address(0)`;
  2. `m.code.length != 0`;
  3. `extcodehash(m) == sload(MODULE_HASH_SLOT)`;
  4. the first three bytes of `m`'s code, as copied by `EXTCODECOPY(m, 0, 0, 3)` and zero-padded on the right when the code is shorter than three bytes, are not `0xef0100`.

  Condition 4 excludes an EIP-7702 delegation designator (`0xef0100 || address`). `EXTCODESIZE`, `EXTCODEHASH`, and `EXTCODECOPY` on a delegated account operate on the 23-byte designator, while a `DELEGATECALL` to that account executes the code of the delegated address. A stored hash that matches therefore pins the designator, not the code that would run in the account frame, and the hash check alone would not identify the executed body ([§6.5](#65-spending-after-migra), [§10.4](spec-part-04.md#104-limits-and-qualification-gates)). Condition 4 is read only after conditions 1–3 pass, so a zero, codeless, or hash-mismatched module is refused without its code being copied. Because of the zero padding, code that is exactly `0xef01` also reads as `0xef0100` and is refused. Such code cannot be deployed under EIP-3541 and would halt on its first instruction, so the padding excludes no deployable module. Code shorter than three bytes that does not start with `0xef` never reads as `0xef0100`. An inadmissible module is never delegated to. Every failed condition produces the same port outcome:
  - `NoModule()` on the `fallback` unknown-selector branch and on known compact selectors when `UPGRADED` is set (once [§8](spec-part-03.md#8-code-upgrades) is active);
  - `abi.encode(uint256(1))` with zero prefund on `validateUserOp`;
  - `abi.encode(bytes4(0xffffffff))` on `isValidSignature`.

  Paths that do not forward read neither module slot nor the module code, so condition 4 adds no cost to them. These paths are the curve and PQ operations served by the core with `UPGRADED` clear, `SEL_EXEC4337`, the base `validateUserOp` and `isValidSignature` wrappers with `MODE_PQ` and `UPGRADED` clear, and value receipt with empty calldata in the clone. `MIGRA` and `pqSetModule` do not evaluate conditions 2–4 at registration ([§6.5](#65-spending-after-migra), [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)).
- **Standard-interface routing to the module (MUST):** The ERC-4337 and ERC-1271 entry points reuse the module admissibility test above (all four conditions) and the per-frame state-mask check below, while applying their own state guards in place of the `fallback` state guard. Two internal helpers are distinguished: `forwardIfAdmissible(st)` delegates to an admissible module and exits the account frame with the module's outcome after the mask check, or returns to its caller without delegating when the module is inadmissible; `forwardModule(st)`, used by the `fallback` unknown-selector branch, calls `forwardIfAdmissible(st)` and then reverts with `NoModule()`. While the code-update channel ([§8](spec-part-03.md#8-code-upgrades)) is inactive, `UPGRADED` (`1 << 59`) is reserved-zero and fails closed across all ports without forwarding (`BadState()` on state-guarded compact selectors and `SEL_EXEC4337`, `NoModule()` on unknown selectors, `1` on `validateUserOp`, `0xffffffff` on `isValidSignature`; `SEL_PUBLISH` ignores `UPGRADED`):
  - `SEL_EXEC4337` is never forwarded. It requires `msg.sender == ENTRYPOINT`, then `ANCHORED` set with `LOCK`, `MODE_PQ`, and `UPGRADED` clear, each failing with `BadState()`. After `MIGRA`, ERC-4337 execution places a module selector in `callData`; the `fallback` unknown-selector branch forwards it to the admissible module with `ENTRYPOINT` as caller ([§7.2](spec-part-03.md#72-erc-4337-spending)).
  - `validateUserOp` returns `1` for any caller other than `ENTRYPOINT`, returns `1` when `LOCK` or `UPGRADED` is set, and with `MODE_PQ` set calls `forwardIfAdmissible(st)` only when `ANCHORED` is set and `LOCK` and `UPGRADED` are clear. Every non-forwarded outcome in this prefix returns `1` with zero prefund ([§7.2](spec-part-03.md#72-erc-4337-spending)).
  - `isValidSignature` calls `forwardIfAdmissible(st)` when `MODE_PQ` is set with `ANCHORED` set and `UPGRADED` clear, including callbacks while `LOCK` is set; every other state with `MODE_PQ` or `UPGRADED` set, and every inadmissible module, returns `0xffffffff` ([§7.3](spec-part-03.md#73-message-signatures)).
  - `decodeValidation` is never forwarded and stays closed under `MODE_PQ | UPGRADED` (`BadState()` in modes `1` and `2`). `SEL_SPEND`, `SEL_UPDATE_SPEND`, `SEL_CONFIG`, `SEL_PQ_CERT`, `SEL_MIGRA`, `SEL_PQ_SPEND`, `SEL_PQ_MODULE`, `SEL_INIT`, and `SEL_PUBLISH` remain served by the immutable core while `UPGRADED` is clear, with the base guards of [§7](spec-part-03.md#7-operations); the base curve bodies stay rejected after `MIGRA` ([§6.4](#64-migra)).
  - A module reached through these entry points inherits the obligations of [§6.5](#65-spending-after-migra) and [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement), including the non-write ERC-1271 obligation and `ENTRYPOINT` caller discipline of [§8.1](spec-part-03.md#81-upgrade-requirements), item 4.

- **Per-frame state-mask check on module delegation (MUST):** On [§5.10](#510-dispatch-and-standard-interfaces) and every other path where the immutable core executes module code in the account frame, `DELEGATECALL` enforces the following wrapper:
  - Before delegating, record `stBefore = sload(STATE_SLOT)` in the frame (reusing the dispatch read if nothing since has modified `STATE_SLOT`).
  - Mask `M = 0xfe00000000000000` ([§5.4](#54-state-word)): covers `LOCK` (bit 57), `ROTATED` (bit 58), `UPGRADED` (bit 59), `ANCHORED` (bit 60), and reserved bits (bits 61–63). The full mask applies to every module delegation in both the base core and the upgrade channel ([§8](spec-part-03.md#8-code-upgrades)), whether `UPGRADED` is clear or set.
  - Execute `DELEGATECALL` with a zero-length output area. Immediately upon return, re-read `stAfter = sload(STATE_SLOT)`. If `((stBefore ^ stAfter) & (M | (stBefore & MODE_PQ))) != 0`, the account frame MUST revert with `BadState()` before `RETURNDATACOPY` and before `RETURN` or `REVERT`, with no restoring `SSTORE`.
  - `MODE_PQ` (bit 56) may transition from `0` to `1` only via an authorized `MIGRA` (including inside a batch or forwarded call, [§8.1](spec-part-03.md#81-upgrade-requirements)); authentication belongs to the `MIGRA` path, while the boundary check allows a `0 -> 1` rise and always rejects a `1 -> 0` drop.
  - `UPGRADED` may transition from `0` to `1` only at the core's own upgrade entry point outside any module delegation ([§8.1](spec-part-03.md#81-upgrade-requirements)); observing `UPGRADED` rise across a module delegation MUST revert with `BadState()`, even if a subframe executed an authorized upgrade.
  - **Core-slot transitions in PQ mode:** when `stBefore & (MODE_PQ | UPGRADED) == MODE_PQ`, the same check point also bounds the core slots. Let `STEP_MAX = 255`, `wBefore` and `hBefore` be the `MODULE_SLOT` word and `MODULE_HASH_SLOT` value already read for the admissibility test, and `wAfter`, `hAfter`, `rootAfter` the `MODULE_SLOT`, `MODULE_HASH_SLOT`, and `PQ_ROOT_SLOT` values re-read after the `DELEGATECALL`. The account MUST revert with `BadState()`, before `RETURNDATACOPY`, if any of the following holds:
    - S1: `(stBefore ^ stAfter) >> 40 != 0`: a bit of the state word outside `nonce` (bits 0–39) changed;
    - S2: `(stAfter - stBefore) mod 2^40 > STEP_MAX`: `nonce` decreased or advanced by more than `STEP_MAX`;
    - M1: `wAfter >> 192 != 0`;
    - M2: `((wAfter >> 160) - (wBefore >> 160)) mod 2^32 > STEP_MAX`: `moduleEpoch` decreased or advanced by more than `STEP_MAX`;
    - M3: `moduleEpoch` unchanged and `wAfter != wBefore` or `hAfter != hBefore`;
    - M4: `moduleEpoch` changed and `validModulePair(address(low160(wAfter)), hAfter)` ([§6.5](#65-spending-after-migra)) is false;
    - R1: `rootAfter == 0`.

    All seven rules are evaluated and combined before a single revert decision, and they add no storage read before the `DELEGATECALL`. They admit every sequence of at most `STEP_MAX` nested core operations of one module frame (`SEL_PQ_CERT`, `SEL_PQ_MODULE`, `SEL_PQ_SPEND`, `SEL_PUBLISH`) and a module's own nonce advance within the bound. With `UPGRADED` set in `stBefore` only the mask check applies; while [§8](spec-part-03.md#8-code-upgrades) is inactive no forwarding port reaches that case.
  - Once the mask check and, in PQ mode, the core-slot transition check pass, copy `returndata` and propagate `RETURN` or `REVERT` byte for byte. A failed child call has already rolled back its own writes. Every nested forward compares the post-delegation state word, module word, module hash, and root with the values saved on entry to that delegation in its own frame.
  - `BadState()` from these checks is the sole case where the account overrides a module's outcome and return data (applying equally wherever `LOCK` forwarding is referenced in [§7.2](spec-part-03.md#72-erc-4337-spending), [§7.3](spec-part-03.md#73-message-signatures), [§7.10](spec-part-03.md#710-errors-and-events), [§8.1](spec-part-03.md#81-upgrade-requirements), [§8.6](spec-part-03.md#86-qualification-tests-and-evidence), and [§11.3](spec-part-04.md#113-state-transitions)).
- Solidity's public function dispatcher adds selector comparisons before `fallback`; their cost is subject to measurement ([§4.3](spec-part-01.md#43-continuous-integration-measurements)) and size/dispatch optimisation ([§4.5](spec-part-01.md#45-cost-optimisations-considered)).

---

## 6 Post-quantum reserve

### 6.1 Reserve at creation

All PQ signatures use **Pure SLH-DSA-SHA2-128s** (FIPS 205), empty context (`""`), and an exact 32-byte message `d`, with no external prehash. The contract accepts no transport-selectable mode or context.

Signer profile (normative for the client kit, unverifiable on-chain by the contract):

- Hedged SLH-DSA signing with a fresh 16-byte `opt_rand` per invocation (FIPS 205 Algorithm 22), seeds drawn from the FIPS 205 distribution, and an entropy source providing at least 124 bits of min-entropy (256-bit design target). The contract also accepts deterministic signatures and cannot verify randomizer freshness.
- Every signing invocation counts toward the key's lifetime signature budget `q_s`, summed across all installations and the full lifetime of the key; evidence that the signer enforces per-installation limits and bounds installation count is required before PQ qualification. Format tests verify wire syntax only, not entropy sources or `EUF-CMA` security.
- Under the assumed analytical model (`q_s <= 2^64` summed across the key's lifetime and all installations, `q_h <= 2^80`), the model yields `T3 < 2^-40` (worst-case log approximately `-40.4813`) with ideal sources and `T3 < 2^-34 < 2^-32` (worst-case log approximately `-34.9681`) with two hypothetical `2^-36` joint budgets; for Keccak, assuming `q_K <= q_h`, `q_setup <= q_h`, at most `1,024` nodes per request or final candidate, and spending queries bounded by `2 * count + 16 <= 526`. These bounds remain conditional on unverified cryptographic hypotheses and hypothetical epsilon assumptions, pending independent cryptographic qualification and graph-coverage verification.

What enters at creation and what does not:

- **Included:** up to 4 fingerprints `keyId = keccak256(pk)` of `SLH-DSA-SHA2-128s` (FIPS 205 final) keys inside `pqRoot`, inside `X`, inside `c`, and thus inside the account address. Every non-zero fingerprint requires a birth PQ proof ([§5.8](#58-atomic-creation-with-full-proofs)). Zero PQ verifications occur during ordinary curve spending.
- **Excluded:** `SLH-DSA-SHA2-128-24` (draft NIST SP 800-230, lacking ACVP test vectors); ML-DSA fingerprints (on-chain verification exceeds per-transaction limits); `leanSPHINCS` or draft EIP schemes (such as EIP-8288); and canary commitments.
- **Quorum:** PQ authority requires at least 2 distinct non-zero fingerprints (`threshold = 2`); 3 or 4 fingerprints tolerate losing one key. Creation with `m = 0` or `m = 1` is permitted with declared reduced protection and grants no PQ authority. Requiring a PQ reserve whenever client hardware supports it is a client obligation, not enforceable on-chain.

### 6.2 Reserve vector and epoch

- The PQ vector has 4 positions and a 32-bit `pqEpoch`, committed via `pqRoot` ([§5.3](#53-configuration-commitment)).
- `openHash` reconstructs `H.pqRoot`, `H.X`, and `H.c`. After `initialize`, any operation using `HashOpening` MUST run both `checkCommitment(st, H.c)` AND `require H.pqRoot == sload(PQ_ROOT_SLOT) else BadConfig()`. `openPq` reconstructs `P.pqRoot` from `pqEpoch || keyId * 4` ([§5.3](#53-configuration-commitment)); any PQ-authorized operation using `PqOpening` MUST run ONLY `require P.pqRoot == currentRoot && P.pqRoot != 0 else BadConfig()`, with no `checkCommitment`. Inside a batch of certificates, each certificate checks against the in-memory `currentRoot` updated by the preceding certificate. A 192-bit check NEVER replaces the full 256-bit root check, including in `MIGRA` and `publishConfig`.
- **Curve/PQ separation by structure (MUST):** `REPLACE`, `ADD`, and `REMOVE` read the opaque `pqRoot`, verify it against `PQ_ROOT_SLOT`, and copy it unmodified. `INIT_RESERVE` is the sole curve-authorized reserve initialization rule: it reads the old verified vector and may add fingerprints only into empty positions when `m < 2` ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)), without modifying or removing any existing fingerprint.
- **PQ authority (`PqPair(d, P.keyIds)`):** Two distinct positions in the verified vector `P.keyIds` holding distinct non-zero fingerprints ([§5.6](#56-compact-calldata-format)). In a certificate, `P.keyIds` comes from that certificate's opening; in the trailing `MIGRA` check, it comes from the final staged opening; in [§8.1](spec-part-03.md#81-upgrade-requirements) point 5, it uses the same predicate. Given first leg `(a, pk_a, sig_a)` and second leg `(b, pk_b, sig_b)` in wire order, `PqPair` evaluates to true if and only if all five conditions hold:
  1. `a < b`;
  2. `keyId[a] != 0` and `keyId[b] != 0`;
  3. `keyId[a] != keyId[b]`;
  4. `keccak256(pk_a) == keyId[a]` and `keccak256(pk_b) == keyId[b]`;
  5. `slhVerify(pk_a, d, sig_a)` and `slhVerify(pk_b, d, sig_b)` per [§6.1](#61-reserve-at-creation).
  At the authentication step, failure of any condition produces `BadAuth()`. A syntactically valid `PqPair` with `a > b` or `a == b` passes `PqPair` element parsing and fails with `BadAuth()` at authentication. Guard, parsing, authentication, and final consumption precedence follow the operation ([§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)–[§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)). Conditions (1)–(4) MUST be checked before calling the SLH verifier: if any fails, the verifier is not called and the error is `BadAuth()`; only when (1)–(4) hold does a verifier infrastructure failure revert with `BadState()` ([§7.10](spec-part-03.md#710-errors-and-events)). Grammar errors (`BadEncoding()`, [§5.6](#56-compact-calldata-format)) remain: leg index outside `[0, 3]`, wrong byte lengths, proof index mismatch in `BirthPqProofs` / `ReserveProofs` / `NewKeyProofs`, and invalid `i0 < i1 < n` in `hdr`.
- Every vector has four slots with distinct non-zero entries: at creation `m in 0..4`; after `INIT_RESERVE`, `m` strictly increases from `0` or `1` to at least `1`; after any certificate, `m >= 2` (any certificate reducing non-zero count below 2 is rejected, so a PQ reserve cannot be disabled by signature).
- `pqEpoch` increments by exactly `1` on every accepted `op = 4` and every certificate, so a root preimage never repeats. Returning to the exact same root requires a Keccak collision; without a collision, an old certificate cannot be replayed even if the vector returns to prior keys.

The signer profile above is an assumption unverifiable from on-chain signatures alone; negative replay/observation caveats ([§10.4](spec-part-04.md#104-limits-and-qualification-gates)) and pending cryptographic qualification remain open, and an initial proof does not guarantee future key availability or recovery if the PQ quorum is lost.

#### Single PqPair predicate and SLH driver in GlauxChecks

`GlauxChecks` implements the sole instance of `PqPair` and the sole SLH driver in the immutable core.

- Evaluation order inside `PqPair`: first wire grammar of both legs; at authentication, conditions (1)–(4) across both legs with zero calls to `V` if any fails (`BadAuth()`); then the two SLH verifications in order `a`, `b`, stopping on the first error.
- SLH driver: `STATICCALL` to `V` calling `verifyPure` ([§6.1](#61-reserve-at-creation)) on `pk`, empty context, exact 32 B digest, and 7,856 B signature. Response MUST be exactly 32 B: word `1` succeeds, word `0` reverts with `BadAuth()`; codeless address, failed call, revert, non-32-byte length, or any word other than `0` or `1` reverts with `BadState()`. `C` does not re-check `V`'s `extcodehash` on every call, and does not compare `V` with `F` at run time because the constructor of `C` already refused `V == F` ([§5.1](#51-components-and-addresses)); `V`'s code identity rests on the per-network deployment lock ([§5.8](#58-atomic-creation-with-full-proofs)).
- Every signed digest is wrapped with the account address (`CALLER`, [§5.1](#51-components-and-addresses)). Single-key proofs (`NewKeyProofs`, `ReserveProofs`, `BirthPqProofs`) use the same driver: binding `keccak256(pk) == fingerprint` (`BadAuth()`) followed by SLH verification.
- `GlauxAccount` and `GlauxCold` contain no SLH driver and never call `V`. Every SLH-verified path in the core passes through `C`: certificates, `MIGRA`, `SEL_PQ_SPEND`, `SEL_PQ_MODULE`, upgrade point 5 when `m >= 2`, `INIT_RESERVE` addition proofs, and creation when `m >= 1` ([§5.6](#56-compact-calldata-format)). Creation with `m == 0` involves no SLH signatures and never calls `C`.

#### Reserve initialization rule

Let `V` be the current vector opened against the full PQ anchor and `W` the proposed vector (both 4 positions independent of curve slots), with `m` counting non-zero entries. Only transitions satisfying all five conditions are accepted:

```text
0 <= m(V) < 2
for every i: V[i] != 0 implies W[i] == V[i]
A = { i | V[i] == 0 and W[i] != 0 }; A is not empty
all nonzero W[i] are distinct
newEpoch = oldEpoch + 1; subject = root(newEpoch, W)
```

Permitted transitions are `0 -> 1`, `0 -> 2/3/4`, and `1 -> 2/3/4`. Transitions `0 -> 0`, `1 -> 1`, moves, replacements, removals, duplicates, and any `op = 4` from `m >= 2` revert with `BadConfig()`. Losing the PQ quorum never re-opens `op = 4`. An existing single fingerprint need not re-sign and stays at its original index. The minimum resulting count is `1` (only certificates enforce `>= 2`). Two current curve keys vote on their slots ([§5.7](#57-signature-domains)) over the base `CONFIG` digest with next `updateNonce`, `op = 4`, `index = 0`, `subject`, and `newSalt`; a `kind = 4` voter instead signs the readable `GlauxReserveConfigVote` struct (next `updateNonce`, `oldPqRoot`, `newPqEpoch`, `newKeyIds`, `newSalt`, `voterIndex`, `voterSlotHash`), whose fields determine the same `subject`. `pqEpoch` and `updateNonce` each increment by `1` (overflow-checked before addition); `n`, curve slots, spend `nonce`, `MODE_PQ`, and `module` do not change. The new commitment incorporates the new root and `newSalt`, emitting `PqChanged` and then `KeyChanged`, with no `Discover` log ([§7.10](spec-part-03.md#710-errors-and-events)). A `1 -> 2` transition does not set `MODE_PQ`; `MIGRA` with a distinct `PqPair` is required.

#### Addition proof rule

`UpdateBlock` for `op = 4` preserves the `UpdateBlock` prefix and appends `PqOpeningOld(132) || newKeyIds(128) || ReserveProofs(A)`. The parser accepts the canonical all-zero old opening, verifies current root/opening/anchor, and never derives `V` from `W` (using no separate selector). Every `ReserveProof` is a `PqSig` (Pure SLH-DSA-SHA2-128s, empty context, 32 B message) in final wire format with no compression or partial proofs.

For each `i` in increasing `A` order: `proofDigest = wrap(PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot, newPqRoot, uint8(i), W[i])`, where `configDigest` is the full wrapped `CONFIG` base digest shared across all addition proofs, whatever the kinds of the two current curve voters (while the two seat votes, `vote_A` for kinds 1–3 or `GlauxReserveConfigVote` for `kind = 4`, apply solely to those voters). This binds account, old and new roots (and epochs through the roots), slot index, vector, `updateNonce`, and `newSalt`, with no `chainId` or expiry so authorization and proofs work identically on every network. Structural field binding holds by fixed ABI layout; concrete cryptographic qualification remains pending (distinct domain strings alone do not prove cryptographic security).

Proof count and indices are derived strictly from `V` and `W`: missing, truncated, extra, duplicate, out-of-order, or unchanged/zero-slot proofs revert with `BadEncoding()`. Well-formed proofs that are cryptographically invalid or bound to a different account, roots, `configDigest`, index, or `keyId` revert with `BadAuth()`; missing/reverting/malformed backend reverts with `BadState()`. These proofs never replace the two current curve signatures and grant no PQ authority by themselves. In `SEL_UPDATE_SPEND`, because no explicit field delimits the last block's `ReserveProofs` from the trailing spend body ([§5.6](#56-compact-calldata-format)), an extra proof or wrong block count `k` still fails without side effects, with the error code determined by parsing the bytes immediately following the last block.

#### Intermediate-state ordering rule

The validation order in [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery) is normative: state `ANCHORED` and not `LOCK`/`MODE_PQ`/`UPGRADED`; curve opening and commitment; `op`/`index` and `X`/`oldRoot`/`oldSalt`; canonical PQ opening and anchor check; preservation, strict growth, and distinctness; overflow checks; proof parsing; two curve signatures; addition proofs; and only then new state, root, and events. Parsers precede semantic checks on parsed fields, without forcing proof reads after a state error. Each block consumes the root produced by the preceding block (`0 -> 1 -> 2` in one batch is valid; `0 -> 2 -> 3` is not). The final spend uses the final staged state; any subsequent error or failed `CALL` rolls back everything, including events.

#### Authority, availability, and history

At `m = 0` or `m = 1`, `pqRoot != 0` does not confer PQ authority: before `MIGRA`, `pqSpend` and `pqSetModule` revert with `BadState()`; `MIGRA` or a certificate against a zero root reverts with `BadConfig()`; against a single-fingerprint root, no syntactically valid pair can satisfy `PqPair` (`BadAuth()`); invalid encoding remains `BadEncoding()`. State guards precede signature checks. Note that history `0 -> 1 -> 2` yields epochs `0 -> 1 -> 2`, whereas `0 -> 2` yields epochs `0 -> 1`, producing distinct roots even for the same vector `W`; each chain history must be delivered identically without implicit merging. Availability and delivery remain subject to the limits declared in [§7.5](spec-part-03.md#75-device-replacement) and [§10.4](spec-part-04.md#104-limits-and-qualification-gates).

### 6.3 Deferred post-quantum certificate

- Signed by two PQ keys in the current vector; the digest binds `oldPqRoot` and `newPqRoot` ([§5.7](#57-signature-domains)) with no `chainId`.
- Every non-zero fingerprint in the new vector that was absent from the old vector MUST also sign its own possession proof ([§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)), without `chainId` or expiry. A certificate missing any such proof cannot be applied on any network: no fingerprint enters a vector without a contract-verified valid SLH signature.
- A certificate is valid on every network whose current PQ root equals `oldPqRoot`, regardless of that network's curve configuration: `REPLACE`, `ADD`, and `REMOVE` leave `PQ_ROOT_SLOT` untouched, while pre-quorum `op = 4` changes must be delivered first ([§7.5](spec-part-03.md#75-device-replacement)).
- **Deferred delivery (MUST be supported):** A certificate is signed once and stored off-device. It need not be submitted immediately: it can be submitted on a network when needed, typically prepended to `MIGRA` (`SEL_MIGRA` with `k >= 1`), with every new-key proof counted in gas and cost estimates ([§6.6](#66-post-quantum-cost-references)).
- Multiple certificates form a chain where each subsequent certificate starts from the root produced by the previous one, applied in order.
- There is no curve-proposed path, delay, or curve veto for PQ certificates.

**Authorization and transport (normative):**

Transport openings are not immutable parts of the signed certificate. The stored PQ authorization consists of account address, `oldPqRoot`, `newPqRoot`, the two public keys and signatures, plus the public key and possession proof for each new fingerprint.

- For a standalone certificate when `MODE_PQ` is clear, the client MUST reconstruct `HashOpening` before submission using the target network's current curve slots and `salt`, keeping `oldPqRoot`, `newPqRoot`, and all signatures unchanged; the contract verifies that opening against both the current curve commitment and `PQ_ROOT_SLOT`. Inside `MIGRA` or when `MODE_PQ` is set, the certificate carries `PqOpening`, which depends solely on `PQ_ROOT_SLOT`: no reconstruction is needed after `REPLACE`, `ADD`, or `REMOVE`, and the contract verifies it solely against the current root.
- Symmetrically, to submit a `REPLACE`, `ADD`, or `REMOVE` `UpdateBlock` after a PQ certificate, the client MUST reconstruct `CurveOpening` and the `pqRoot` field using the current PQ reserve, keeping the authorized `updateNonce`, `op`, `index`, `subject`, `newSalt`, and signatures unchanged. The voting slots required by the authorization cannot be changed.
- Reconstruction uses published configuration, events, and stored authorizations; it does not require retired private keys.
- Sequence generators MUST verify: `REPLACE`/`ADD`/`REMOVE` followed by a reconstructed standalone certificate; certificate followed by a reconstructed `REPLACE`/`ADD`/`REMOVE`; and `REPLACE`/`ADD`/`REMOVE` followed by `MIGRA` with prepended certificates without reconstruction ([§11.3](spec-part-04.md#113-state-transitions)). Stale openings MUST fail while reconstructed openings MUST succeed without re-signing or altering the authorization.
- The client also retains the two voter indices and typed identities for curve signers, plus possession signatures where required. The old transport `salt` is replaced by the current `salt`, while the signed `newSalt` does not change. Signatures cover the digests of [§5.7](#57-signature-domains), not the raw `UpdateBlock`/`HashOpening` serialization. The contract never accepts a stale opening merely because signatures are valid: both commitment and root checks apply to `CurveOpening` and `HashOpening`, and the root check applies to `PqOpening`. If an intervening curve change removed a required signer of a pending curve update, simple transport reconstruction is impossible because that update is no longer authorizable in that state. Ambiguous certificates or lost authorization data remain client risks ([§10.4](spec-part-04.md#104-limits-and-qualification-gates)). These rules do not make `expectedConfig` fields inside ERC-4337 `UserOperation`s interchangeable, as `userOpHash` commits to them.

### 6.4 MIGRA

- **Who:** the user, using two PQ keys from the current vector, from any client capable of assembling the message. No server, global switch, or third party; the contract never triggers `MIGRA` automatically.
- **When:** whenever the user decides. The client MUST offer `MIGRA` at all times and MUST explain the declared risk: anyone breaking classical curves before `MIGRA` can spend. The client MAY suggest `MIGRA` upon public news of curve compromise; the contract reads no external signal.
- **What it does (MUST):** applies `0–4` prepended certificates; verifies `PqPair` on the `MIGRA` digest; sets `MODE_PQ`; and if `module != address(0)`, sets `MODULE_SLOT = module || moduleEpoch 1` and `MODULE_HASH_SLOT = moduleCodeHash`. `MIGRA` does NOT require the module bytecode to be deployed yet on that chain ([§6.5](#65-spending-after-migra)). Those `MODULE_SLOT` and `MODULE_HASH_SLOT` writes describe the base core; when `UPGRADED` is set, the core forwards `SEL_MIGRA` to `A` before base guards, and `A` verifies state, prefix, root, and signatures in the order of [§8.1](spec-part-03.md#81-upgrade-requirements) and [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement) and installs the scheme in `Q, H`.
- `MIGRA` and its prepended certificates use `PqOpening` and do not open the curve commitment: `REPLACE`, `ADD`, or `REMOVE` mined between signing and inclusion does not make `MIGRA` fail with `BadConfig()`. `MIGRA` remains valid as long as its signed root matches the current root; only a two-key PQ certificate changes the root, which anyone holding the public copy could submit first—hence `MIGRA` is signed over the root resulting from any pending certificates prepended to it ([§6.3](#63-deferred-post-quantum-certificate)). On a chain still at `m < 2`, previously authorized `op = 4` additions toward the quorum must be delivered first without skipping; a `MIGRA` signed on a future root is not yet valid there (pre-quorum sequencing rule).
- `MIGRA` uses neither `ecrecover` nor `0x100`, and MUST remain functional after a fork that removes them.
- **After `MIGRA` (MUST):** every base curve operation is rejected (`BadState()` for native spend, `updateAndSpend`, and `config`; `decodeValidation` and `execute4337WithCallGas` revert with `BadState()`; `validateUserOp` and `isValidSignature` forward to an admissible `MODULE_SLOT` module under [§5.10](#510-dispatch-and-standard-interfaces) and [§6.5](#65-spending-after-migra), and otherwise return `1` and `0xffffffff` respectively; ERC-4337 execution reaches the module through a module selector).
- `MIGRA` omits `chainId` intentionally so anyone can submit it on every chain, including chains where the user holds no native gas (someone else pays gas for the emergency migration).

### 6.5 Spending after MIGRA

- **Built-in PQ spend (always available, MUST):** `SEL_PQ_SPEND` with two SLH-DSA signatures over the `PQSPEND` digest binding the current `pqRoot`, sharing the spend `nonce` and `LOCK` guard with curve spends (historical prototype reference: `3,056,147` gas on Ethereum; pending measurement on the current design). Serves as the permanent fallback if a module is missing or broken.
- **Optional module:** For non-empty calldata without a known selector, with any `callvalue`, the account forwards via `DELEGATECALL` to `module` only when `LOCK` is clear, `MODE_PQ` is set, `module != address(0)`, `module.code.length > 0`, `extcodehash(module) == sload(MODULE_HASH_SLOT)`, and the first three bytes of `module`'s code (zero-padded on the right) are not the EIP-7702 delegation designator prefix `0xef0100` at call time ([§5.10](#510-dispatch-and-standard-interfaces)); otherwise [§5.9](#59-receiving-assets) applies. Checking `extcodehash` on every call ensures that an upgrade activates only on chains where the expected code is deployed, and it closes metamorphic-code risks. Refusing the designator prefix keeps that check bound to the code that `DELEGATECALL` executes.
- The module enables installing a cheaper daily post-quantum verification scheme (e.g., an ML-DSA precompile verifier or EIP-8288 scheme), subject to abstract authorization, a recomputable 32 B digest, and scheme rotation under PQ authority only.
- **Standard interfaces after `MIGRA` (`UPGRADED` clear, MUST):** ERC-4337 and ERC-1271 reach the same admissible module, under the routing of [§5.10](#510-dispatch-and-standard-interfaces), the per-frame state-mask check, and the core-slot transition check:
  - `SEL_EXEC4337` is closed after `MIGRA`: it reverts with `BadState()` for every caller and never reaches the module. ERC-4337 execution after `MIGRA` uses a module selector in `callData`, which the `fallback` unknown-selector branch forwards with `ENTRYPOINT` as `msg.sender` under the state guard of [§5.10](#510-dispatch-and-standard-interfaces) (`ANCHORED` and `MODE_PQ` set, `LOCK` and `UPGRADED` clear); a missing or inadmissible module reverts with `NoModule()`.
  - `validateUserOp` from `ENTRYPOINT` delegates to the module only when `ANCHORED` is set and `LOCK` is clear; otherwise, or when no admissible module is installed, it returns `1` with zero prefund. Any other caller receives `1` before any module read.
  - `isValidSignature` delegates to the module whenever `ANCHORED` is set, including callbacks during `Calls` while `LOCK` is set, where the mask check requires `LOCK` to return unchanged (`1 -> 1`); an unanchored account or a missing or inadmissible module returns `0xffffffff`. `callvalue > 0` reverts at nonpayable ABI dispatch.
  - `decodeValidation` stays closed under `MODE_PQ` (`BadState()`), and `SEL_PQ_SPEND`, `SEL_PQ_CERT`, `SEL_PQ_MODULE`, `SEL_PUBLISH`, and all other core selectors remain served by the immutable core while `UPGRADED` is clear.
  - A module serving ERC-4337 or ERC-1271 inherits the non-write ERC-1271 obligation (including callbacks while `LOCK` is set) and the `ENTRYPOINT` caller discipline of [§8.1](spec-part-03.md#81-upgrade-requirements), item 4 ([§7.2](spec-part-03.md#72-erc-4337-spending), [§7.3](spec-part-03.md#73-message-signatures)).
  - Curve-only authorization never executes after `MIGRA`. In a bundle where an earlier `UserOperation` executes `MIGRA`, a later `UserOperation` validated before `MIGRA` by the base curve path reaches `SEL_EXEC4337` on a migrated account and reverts with `BadState()`. Inside one `execute4337WithCallGas` batch, once a call has set `MODE_PQ` (directly through `SEL_MIGRA` or through a callee that submits it), every later call of the batch reverts with `BadState()` before it runs, reverting the whole batch ([§6.4](#64-migra), [§7.2](spec-part-03.md#72-erc-4337-spending)). A module selector is executed by the module, which MUST NOT execute a call it did not itself validate.
- `SEL_PQ_MODULE` rotates or removes the module under PQ authority, incrementing `moduleEpoch` by `1` with no `chainId`.
- When `UPGRADED` is set, the core upgrade module `A` executes the built-in SLH fallback spend; for optional scheme `B`, the client uses the transport specified in [§8.1](spec-part-03.md#81-upgrade-requirements) point 4(a), and `B` receives its original calldata via `DELEGATECALL` in the account frame with the original caller. A zero module pair leaves the built-in SLH fallback active. Only PQ-authenticated `MIGRA` and `pqSetModule` select, replace, or remove `B`; an emergency fix from `A` to `A'` adds no checks to `B`'s spending path, and fixing `B` requires the user's PQ authorization.

Module pair rules:

- `module == address(0)` requires `moduleCodeHash == bytes32(0)`.
- `module != address(0)` requires `moduleCodeHash != bytes32(0)` and `moduleCodeHash != keccak256("")`.
- Both `MIGRA` and `pqSetModule` enforce `validModulePair` even when module code is not yet deployed on that chain; an invalid pair reverts with `BadConfig()`.
- **Registration is stateless with respect to module code (MUST):** `MIGRA` and `pqSetModule` check only the shape of the pair (`validModulePair`). Neither reads `module`'s code, code size, code hash, or code prefix. The signed pair omits `chainId` and is deliverable on every copy, including copies where `module` is not yet deployed or where its code differs. A registration-time code check would make delivery depend on per-chain state at delivery time, and it would not bind later forwarding attempts. All four admissibility conditions of [§5.10](#510-dispatch-and-standard-interfaces) are therefore evaluated at call time, in `forwardIfAdmissible`. A pair whose `module` holds an EIP-7702 delegation designator, and whose `moduleCodeHash` is that designator's hash, is accepted at registration. It is then refused on every forwarding port, with no delegation (`NoModule()`, `1` with zero prefund on `validateUserOp`, `0xffffffff` on `isValidSignature`). With `UPGRADED` clear, built-in `SEL_PQ_SPEND` and `pqSetModule` stay available to spend or to replace the pair.
- Forwarding checks execute in strict order: state mask, then the four module admissibility conditions in the order of [§5.10](#510-dispatch-and-standard-interfaces), with no `callvalue` check. Failure of the state mask or any module check reverts with `NoModule()`. During `Calls` of a PQ spend, `LOCK` disables module forwarding even when the module has valid code, so any unknown-selector call or callback to the module reverts with `NoModule()`, `SEL_EXEC4337` reverts with `BadState()`, and `validateUserOp` returns `1`; the sole exception is `isValidSignature`, which forwards with `LOCK` held unchanged.
- In the base core, `pqSetModule` requires `MODE_PQ` set and `LOCK`/`UPGRADED` clear; in the upgraded core, the guards and epoch in `Q` of [§8.1](spec-part-03.md#81-upgrade-requirements) point 4(a) apply. Before incrementing, `moduleEpoch < 2^32 - 1` is required (`Overflow()` otherwise), and the digest binds `nextEpoch`. Removing a module (`module == address(0)`) preserves and increments `moduleEpoch` rather than resetting it to zero. The opening is `PqOpening` and MUST verify the PQ anchor ([§6.2](#62-reserve-vector-and-epoch)) without opening the curve commitment; format and signatures are verified before writing module, hash, or epoch. No forward without deployed matching code can succeed as a module call.
- Because the module runs via `DELEGATECALL`, it holds full authority over account storage (installed solely by two PQ keys, declared limit in [§10.4](spec-part-04.md#104-limits-and-qualification-gates)), except that each forwarded frame must leave `STATE_SLOT`, `MODULE_SLOT`, `MODULE_HASH_SLOT`, and `PQ_ROOT_SLOT` within the core-slot transition bounds of [§5.10](#510-dispatch-and-standard-interfaces). A qualified PQ module MUST preserve `PUBLISHED_SLOT`, its layout, and the monotonicity rules of [§5.4](#54-state-word), MUST NOT directly read or write `PUBLISHED_SLOT`, and MUST NOT emit `Configured`. `SEL_PUBLISH` remains a recognized core selector on both base and upgraded copies (handled directly by the base core, or forwarded by the core to `A` when `UPGRADED` is set even under `LOCK` per [§8.1](spec-part-03.md#81-upgrade-requirements), never delegated to `B`). Qualification must verify installation, replacement, removal, and forwarded calls on an already-published account copy.

### 6.6 Post-quantum cost references

> [!NOTE]
> All measurements below are **historical prototype references** or **derived estimates**, NOT measurements on the qualified release build and NOT cost gates or pass/fail thresholds.

| Item | Historical gas (Ethereum) | Status / Notes |
|---|---:|---|
| `MIGRA`, 2 SLH-DSA signatures | 3,007,773 | Historical prototype reference; `16,028 B` calldata |
| Spend after `MIGRA` | 3,056,147 | Historical prototype reference. The historical comparison reported 40× Safe L2. |
| PQ certificate, 2 signatures | 3,150,121 / 2,981,460 | Historical prototype reference; verifier gas varies by tens of thousands across signatures |
| `MIGRA` with optimised verifier | ~1.1–1.5 M | Derived estimate, unmeasured; pending measurement |

**Derived, unmeasured design deltas relative to an unanchored `HashOpening`-only design** (computed from the [§5.6](#56-compact-calldata-format) grammar using the accounting schedule of [§4.3](spec-part-01.md#43-continuous-integration-measurements) and [§4.6](spec-part-01.md#46-derived-design-deltas): Keccak `30 + 6` gas per 32 B word; calldata `16` gas per non-zero byte, `4` gas per zero byte; `n` = number of curve slots; pending full-code measurement):

| Item | Calldata delta | Keccak delta (schedule gas) | Storage writes |
|---|---|---|---|
| Each PQ opening: `PqOpening` (132 B) vs `HashOpening` (`165 + 32n` B) | `-(33 + 32n)` B: `-129` (`n=3`), `-161` (`n=4`) | `-2` hashes (`X` 65 B / 3 words and `c` `34 + 32n` B / 5 or 6 words): `-108` (`n=3`), `-114` (`n=4`) | — |
| `ANCHORED` opening | — | `ROTATED` always set: no operational pre-`ROTATED` case | — |
| Each certificate with `PqOpening` (in addition to its opening) | — | `-2` hashes (`X'` and `c'`): `-108` (`n=3`), `-114` (`n=4`) | When `MODE_PQ` is set, `STATE_SLOT` is not written (gas un-derived; depends on slot state) |
| `pqRoot` inside `PQSPEND` digest | `0` B | Struct grows from 160 to 192 B (5 to 6 words): `+6` | — |

Compared to the unanchored grammar, `k` certificates with `q` total new fingerprints give calldata delta `-(k + 1)(33 + 32n) + 7,889q` B (the openings remove `(k + 1)(33 + 32n)` bytes and the new `PQCERTKEY` proofs add `7,889q` bytes) and opening Keccak delta `-(4k + 2)` hashes, i.e., `-(2k + 1) * 108` gas (`n = 3`) or `-(2k + 1) * 114` gas (`n = 4`). For `k = 0, n = 3`: `-129 B` and `-108` gas; for `k = 4, n = 4, q = 0`: `-805 B` and `-1,026` gas. Each removed byte saves `4` to `16` schedule gas; L1 data fees and integration overhead are unmeasured. `SEL_PQ_SPEND`: `-(33 + 32n)` B, `-108`/`-114` Keccak gas, `+6` gas for `pqRoot` in the digest; `pqSetModule` matches `PQSPEND` without the `+6`. A standalone certificate with `MODE_PQ` clear gains no opening reduction while all new-key proofs must still be counted. None of these derived deltas qualifies a complete transaction.

**Proof costs outside creation (derived model + unknown residual `U`):**

The following derived gas model covers a standalone certificate with `r` new-key proofs: `C + ceil(r * (M - I) / 2) - (2 + r) * delta`, with `C = 3,150,121`, `M = 3,007,773`, `I = 21,000`, `delta = 538,307`.

| New keys `r` | Standalone certificate gas + `U` | Ethereum USD (p50–p90) | Base USD (p50–p90) | Arbitrum USD (p50–p90) |
|---|---|---|---|---|
| 1 | 3,028,587 | 0.556795546–4.561726310 | 0.042596293–0.045578179 | 0.140708938–0.141703153 |
| 4 | 5,893,825 | 1.083559928–8.877412658 | 0.082895124–0.088698066 | 0.273828639–0.275763446 |

USD figures reflect p50–p90 prices as of 2026-11-04 excluding L1 data fees, operator fees, and submitter compensation; Optimism is unmeasured. Safe has no equivalent PQ certificate; the historical Safe ECDSA owner-change reference on Ethereum (`87,726` gas, [§4.2](spec-part-01.md#42-operation-cost-comparison)) serves solely as a non-equivalent economic reference (derived ratios `34.52×` and `67.18×` at `U = 0`). For `MIGRA` with `k` certificates and `q` new keys, cost follows the multi-certificate `MIGRA` cost formula in [§4.3](spec-part-01.md#43-continuous-integration-measurements) rather than an isolated certificate figure. Equivalent comparison procedures for standalone PQ certificates and for `MIGRA` with `PQCERTKEY` proofs remain to be defined. Final transaction costs remain unqualified. Derived + `U` examples under the same 2026-11-04 pricing and exclusions:

- `G(0, 0) = 1,931,159` gas: Ethereum `$0.355037–$2.908755`, Base `$0.027161–$0.029063`, Arbitrum `$0.089722–$0.090356`.
- `G(1, 1) = 4,959,746` gas: Ethereum `$0.911833–$7.470482`, Base `$0.069758–$0.074641`, Arbitrum `$0.230431–$0.232059`.
- `G(1, 4) = 7,824,986` gas: Ethereum `$1.438597–$11.786171`, Base `$0.110056–$0.117761`, Arbitrum `$0.363551–$0.366120`.

`INIT_RESERVE` follows the reserve initialization rule exclusively. No full measurement exists for the complete `op = 4` prefix, two curve signatures, old opening, slot writes, and events; total cost is **unmeasured** (unknown residual `U_IR`). The derived subtotal for the `a` additions alone (`a in 1..4`) is `a * (822,187 + 16 * 7,889) = 948,411a` gas (`822,187` is the corpus sample maximum, not a universal upper bound across all signatures, and calldata content varies). For `a = 1` / `a = 4`, that subtotal is `948,411` / `3,793,644` gas (`10.81×` / `43.24×` the historical `87,726` gas Safe ECDSA owner-change reference). Under 2026-11-04 p50–p90 pricing (excluding L1 data fees, operator fees, and submitter compensation; Optimism unmeasured; derived + `U_IR`):

- `a = 1`: Ethereum `$0.174362–$1.428518`, Base `$0.013339–$0.014273`, Arbitrum `$0.044063–$0.044375`.
- `a = 4`: Ethereum `$0.697449–$5.714072`, Base `$0.053357–$0.057092`, Arbitrum `$0.176254–$0.177499`.
- Safe `87,726` gas Ethereum reference: `$0.016128–$0.132135`.

Full transaction measurement remains pending. Every required addition proof and every reserve initialization check remains mandatory.

### 6.7 Consequences of broken curves

An adversary able to forge classical curve signatures before `MIGRA` can spend funds and rotate curve keys, including choosing `newSalt`, so an honest salt provides no defense in that scenario. A single 192-bit commitment alone would allow finding two configurations—one installable with the legitimate reserve and another openable with an adversarial reserve—at generic collision complexity `~2^96` classical queries, or `~2^64` queries with proportional quantum memory under the BHT model (derived theoretical bounds, not executed attacks or verified cost estimates).

The full 256-bit `PQ_ROOT_SLOT` fixes the PQ state, and independent PQ authority requires a `PqPair` (`m >= 2`). `REPLACE`, `ADD`, and `REMOVE` never write `PQ_ROOT_SLOT`; `INIT_RESERVE` is closed once `m >= 2` (and restricted to strict additive initialization when `m < 2`); every PQ operation checks the full 256-bit root. Even if an adversary installed a 192-bit commitment collision, `MIGRA` with a different reserve would fail with `BadConfig()`. Replacing an `m >= 2` reserve requires two valid current PQ signatures or breaking the underlying hash/signature assumptions. A holder with an available PQ quorum therefore retains `MIGRA` and the account address under those assumptions: because `MIGRA` and its prepended certificates verify only `PQ_ROOT_SLOT`, an intervening curve rotation cannot cause them to fail with `BadConfig()`.

A standalone PQ certificate submitted while `MODE_PQ` is clear still opens the curve commitment, so an intervening curve rotation can invalidate its `HashOpening` (`BadConfig()`) at most `2^16 - 1 - updateNonce` times per account copy, requiring transport reconstruction without new PQ signatures ([§6.3](#63-deferred-post-quantum-certificate)); once `updateNonce` reaches `2^16 - 1`, no further curve configuration change can occur on that copy. Remaining declared limits are the per-network spend race prior to `MIGRA` and the initial 160-bit `CREATE2` address binding at creation, with no canary mechanism.

This separation does not by itself prove full quantum security for the entire system: independent cryptographic evaluation MUST qualify `keyId` hashing, the 256-bit PQ root, SLH-DSA verification, initialization, and chosen-input models, and when `m < 2`, two adversarial curve keys can still gain PQ authority by adding their own fingerprints or block availability ([§10.4](spec-part-04.md#104-limits-and-qualification-gates)). Cryptographic qualification remains an open release requirement, and anchor storage costs still require measurement.
