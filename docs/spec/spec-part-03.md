# glaux Specification — Part 3: Operations, Code Upgrades, and Device Compatibility

> **Scope note:** This document is Part 3 of the public `glaux` specification, covering [`§7`](#7-operations) ([`§7.1`](#71-native-spending)–[`§7.10`](#710-errors-and-events)), [`§8`](#8-code-upgrades) ([`§8.1`](#81-upgrade-requirements)–[`§8.7`](#87-upgrade-cost-interpretation)), and [`§9`](#9-device-compatibility). See [Part 1](spec-part-01.md) for scope, assumptions, and cost measurement ([`§0`](spec-part-01.md#0-qualification-requirements)–[`§4`](spec-part-01.md#4-cost-measurement)), [Part 2](spec-part-02.md) for the account model and post-quantum reserve ([`§5`](spec-part-02.md#5-account-model)–[`§6`](spec-part-02.md#6-post-quantum-reserve)), and [Part 4](spec-part-04.md) for the threat model, property tests, and specification boundaries ([`§10`](spec-part-04.md#10-threat-model)–[`§11`](spec-part-04.md#11-property-tests), [`§14`](spec-part-04.md#14-specification-boundaries)). All unmeasured items and historical prototype figures retain explicit evidence labels (`historical-measurement`, `derived`, `estimate`, `pending`) per [§4.1](spec-part-01.md#41-measurement-method).

---

## 7 Operations

Each subsection below specifies who signs, what the contract verifies in exact order, errors, events, and expected gas with provenance.

### 7.1 Native spending

On an upgraded copy, the immutable dispatcher checks anchoring and the lock before forwarding `SEL_SPEND` to the admissible replacement core. The following pseudocode describes the base body. [§8.1](#81-upgrade-requirements)

**Signers:** Two curve keys from distinct seats, each signing its per-seat vote ([§5.7](spec-part-02.md#57-signature-domains)): `vote_A(d_SPEND, i, h)` for kinds 1–3, or the readable `GlauxSpendVote` typed data for `kind = 4`. The transaction sender pays gas; any reimbursement to the sender is an ordinary call inside the signed batch (no dedicated reimbursement mechanism exists).

```text
spend():                                                   // SEL_SPEND
  st = sload(STATE_SLOT)
  require st & ANCHORED != 0 else BadState
  require st & (LOCK | MODE_PQ | UPGRADED) == 0                  else BadState
  validUntil = u40(4); require validUntil != 0 && block.timestamp <= validUntil      else Expired
  (o, p) = openCurve(9);  checkCommitment(st, o.c)
  p0 = p; p = sigEnd(o.kind0, p); p1 = p; p = sigEnd(o.kind1, p)
  (callsHash, end) = hashCalls(p);  require end == calldatasize  else BadEncoding
  n = st & NONCE_MASK;  require n < 2^40 - 1                     else Overflow
  d = wrap(SPEND_TYPEHASH, chainid, n, validUntil, callsHash)
  require currentPair(o,d) else BadAuth
  sstore(STATE_SLOT, (st + 1) | LOCK);  runCalls(p);  sstore(STATE_SLOT, st + 1)
  emit Executed(d)                                         // anonymous LOG1
```

For `runCalls`—including the execution paths in [§7.2](#72-erc-4337-spending) and [§7.8](#78-migra-spending-and-module-replacement)—the account MUST prepare input and memory with empty output before EVERY `CALL`. Let `g` be the remaining gas measured after the copy, and let `B` (fixed in bytecode) be the qualified upper bound on remaining costs up to child gas assignment (instructions, cold accesses including EIP-7702 delegated targets, value transfer, and new empty-account creation). It remains an unverified assumption (`pending` per network and per fork) that `B` upper-bounds all such costs; wherever `B` fails to upper-bound them, the `CALL` could pass less than `m` to the child without reverting, so a network is NOT qualified for spending until release qualification ([§4.4](spec-part-01.md#44-network-and-release-qualification)) proves this bound. Set `m` to the signed `minCallGas`. `B` is `B_NEW = 250,000` when the call transfers positive value to a target with zero balance and no code (`BALANCE(to) == 0 && EXTCODESIZE(to) == 0`, read after the copy and before `g`), and `B_CALL = 39,456` otherwise; a zero-value call reads neither. If `g < B` or `(g - B) - floor((g - B) / 64) < m`, revert with `BadState()` before the `CALL`. Pass `m` as the `CALL` gas argument without counting the `2,300`-gas value-transfer stipend inside `m`. The ERC-4337 validator checks format and signatures only; the available-gas guard runs solely during execution. No execution path accepts the calldata grammar without `minCallGas`.

Calls execute via `CALL` only (never `DELEGATECALL`). A revert in any call rolls back the entire spend and bubbles its revert data verbatim; under ERC-4337, validation and execution are separately atomic ([§7.10](#710-errors-and-events)). Reentering the account during `Calls` finds `LOCK` set, causing every curve operation to revert with `BadState()`. Reentering with non-empty calldata and no known selector from an external caller (`msg.sender != address(this)`) produces `NoModule()` at every `callvalue` ([§5.9](spec-part-02.md#59-receiving-assets)), while a direct self-call (`msg.sender == address(this)`) routes to an admissible module under the return guard ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). If the `CALL` inside `runCalls` reverts with those bytes, the spend propagates them and reverts to pre-state; if the recipient catches the subframe revert and returns success, `runCalls` proceeds.

The bytecode constants are `B_CALL = 2,600 + 2,600 + 9,000 + 25,000 + 256 = 39,456` gas and `B_NEW = 250,000` gas. `CALL` charges `25,000` gas only when transferring positive value to an empty recipient per EIP-161 (empty code, zero nonce, zero balance), and EIP-150 subtracts the pre-call charge before applying the `63/64` rule; EIP-150, EIP-161, and EIP-7702 gas assumptions remain `pending` live command verification. `B_NEW` applies to every recipient that the account cannot prove non-empty from `BALANCE` and `EXTCODESIZE`. Its `250,000 - 36,641 = 213,359`-gas margin over the current worst case below keeps the guard an upper bound if a fork reprices account creation. A recipient with a nonzero nonce, zero balance, and no code is not empty under EIP-161 but is still charged `B_NEW`: the guard overstates, and never understates, the cost. A value transfer to a target with a balance or code, and every zero-value call, keeps `B_CALL`. Because an EIP-7702 designator (`0xef0100 || addr`) counts as non-empty code, cold delegated-target access and new-account creation are mutually exclusive. With `41` gas measured in the local path (`derived` from isolated probe measurement), the worst case is `max(2,600 + 2,600 + 9,000, 2,600 + 9,000 + 25,000) + 41 = 36,641` gas, leaving a `39,456 - 36,641 = 2,815`-gas margin. For a recipient with code, the worst case is `2,600 + 2,600 + 9,000 + 41 = 14,241` gas; the `39,456 - 14,241 = 25,215`-gas margin buffers against network/fork variations in pre-dispatch costs (`pending` per network and fork, [§3](spec-part-01.md#3-assumptions)).

Expected gas: rows 2–4, 6–8, and 10–12 of [§4.2](spec-part-01.md#42-operation-cost-comparison) (`historical-measurement`) adjusted by the derived design deltas of [§4.6](spec-part-01.md#46-derived-design-deltas). Historical prototype example (`DC B`, `historical-measurement`): ETH send `64,419` gas, Base execution ratio `0.873×` Safe.

### 7.2 ERC-4337 spending

On an upgraded copy, the immutable dispatcher forwards ERC-4337 validation and execution only for EntryPoint calls to an anchored, unlocked account with an admissible replacement core. The following pseudocode describes the base bodies. Decoder modes 1 and 2 reject upgraded state. [§8.1](#81-upgrade-requirements)

When `UPGRADED` is clear and an anchored, unlocked copy requests a module-specific operation, `validateUserOp` can reach the module in either account mode. With `MODE_PQ` set, `validateUserOp` rejects the base `SEL_EXEC4337` route and otherwise reaches the admissible `MODULE_SLOT` module of [§6.5](spec-part-02.md#65-spending-after-migra) after the core's own caller and state guards ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)): it delegates only for `ENTRYPOINT` with `ANCHORED` set and `LOCK` clear, returning `1` with zero prefund in every other case. `execute4337` is never delegated and reverts with `BadState()` whenever `MODE_PQ` is set. ERC-4337 execution on a migrated account places a module selector in `callData`, which the `fallback` unknown-selector branch forwards to the module with `ENTRYPOINT` as caller (`NoModule()` for a missing or inadmissible module). The module inherits the `ENTRYPOINT` caller discipline of [§8.1](#81-upgrade-requirements), item 4, and `decodeValidation` stays closed (`BadState()`).

**Signers:** Two current curve keys, each signing its per-seat vote ([§5.7](spec-part-02.md#57-signature-domains)): derived from `d_USEROP` for kinds 1–3, or the readable `GlauxUserOpVote` typed data (`userOpHash`, `validUntil`, `voterIndex`, `voterSlotHash`) for `kind = 4`; key changes take effect immediately without roles or delays. Both `validateUserOp` and `execute4337` accept `callvalue > 0` per [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces): crediting value leaves the semantics specified here unchanged and introduces no value-based rejection.

The EntryPoint address is fixed at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. The `callData` includes `expectedConfig` (the full authorizing `c`) and `expectedUpdateNonce`, both already covered by `userOpHash` via `op.callData` so the client cannot reconstruct them after signing. `expectedUpdateNonce` keeps a revoked `UserOperation` invalid even if the same configuration is restored. A PQ rotation changing `c` conservatively invalidates pending `UserOperation`s even without changing curve keys. No validation tickets are stored.

```text
decodeValidation(mode, callData, signature, digest) view returns (uint256 a, uint256 b, uint256 c):
  // ABI: decodeValidation(uint8,bytes,bytes,bytes32); no compact grammar other than GlauxCodec
  // 0 = split ordinary signature; 1 = verify 4337; 2 = verify 1271
  require mode in {0,1,2} else BadEncoding
  if mode == 0:
    parse validUntil, CurveOpening, CurveSig0, CurveSig1 from signature using GlauxCodec
    return (endOfOrdinaryPrefix, signature.length - endOfOrdinaryPrefix, 0)
  st = sload(STATE_SLOT)
  require st & ANCHORED != 0 && st & (MODE_PQ | UPGRADED) == 0 else BadState
  if mode == 1:
    require st & LOCK == 0 else BadState
    split signature with exactly the mode-0 parsers
    parse entire callData as SEL_EXEC4337, expectedConfig, expectedUpdateNonce, Calls
    require exact consumption of callData and of the ordinary signature prefix else BadEncoding
    if birth suffix nonempty:
      decode exactly one BirthSegment with GlauxCodec; no verification of birth signatures or writes
      require create2Address(H.c) == address(this) else BadConfig
    require validUntil != 0 else Expired  // NO TIMESTAMP here; EntryPoint checks expiration
    require expectedConfig == opening.c && expectedUpdateNonce == updateNonce(st) else BadConfig
    checkCommitment(st, opening.c)
    require currentPair(opening, wrap(USEROP_TYPEHASH, digest, validUntil)) else BadAuth  // kind 4: GlauxUserOpVote (§5.7)
    return (uint256(validUntil) << 160, 0, 0)
  // mode == 2, callable by 1271 only in this wrapper flow
  require callData.length == 0 else BadEncoding
  parse exact entire signature: validUntil, CurveOpening, CurveSig0, CurveSig1
  checkValidUntil(validUntil)  // TIMESTAMP permitted only in the 1271 branch
  checkCommitment(st, opening.c)
  require currentPair(opening, wrap(MESSAGE_TYPEHASH, chainId, digest, validUntil)) else BadAuth  // kind 4: GlauxMessageVote (§5.7)
  return (1, 0, 0)

validateUserOp(op, userOpHash, missing) returns (uint256 validationData):
  st = sload(STATE_SLOT)
  if msg.sender != ENTRYPOINT: return 1
  if st & (LOCK | MODE_PQ | UPGRADED) != 0:
    if st & UPGRADED == 0 && op.callData.length >= 4 && bytes4(op.callData[:4]) == SEL_EXEC4337: return 1
    // With ANCHORED set and LOCK clear, forward to the admissible module or replacement core.
    if st & (LOCK | ANCHORED) == ANCHORED: forwardIfAdmissible(st)
    return 1                                                  // LOCK set, unanchored, or no admissible module; zero prefund
  if st & ANCHORED != 0 && (op.callData.length < 4 || bytes4(op.callData[:4]) != SEL_EXEC4337):
    forwardIfAdmissible(st)
    return 1
  try this.decodeValidation(0, emptyBytes, op.signature, bytes32(0)) returns (a,b,c):
    prefixEnd = a; birthLength = b
  catch: return 1  // generic catch, including empty revert and internal OOG
  // bounds checked before slicing/subtraction; no checked arithmetic can revert outside a caught call
  if prefixEnd > op.signature.length: return 1
  if birthLength != op.signature.length - prefixEnd: return 1
  birthOk = true
  if birthLength != 0 && st == 0:
    if op.signature[prefixEnd] == 0: return 1  // reject accidental native PQ birth via classical signature prefix
    // non-static self CALL to the EXISTING compact SEL_INIT, value 0, no returndata copy
    birthOk = lowLevelSelfCall(SEL_INIT || op.signature[prefixEnd:], value=0)
    // failure rolls back all writes/events of initialize; false includes empty revert and inner OOG
  validationData = 1
  if birthOk:
    try this.decodeValidation(1, op.callData, op.signature, userOpHash) returns (a,b,c):
      validationData = a
    catch: validationData = 1
  // missing is EntryPoint's missingAccountFunds; outside both self-calls and all try/catch blocks, after birth attempt:
  st = sload(STATE_SLOT)
  if st & ANCHORED != 0 && missing != 0:
    lowLevelCall(ENTRYPOINT, value=missing, input=emptyBytes, outputSize=0) // ignore success

isValidSignature(hash, signature) nonpayable returns (bytes4):
  st = sload(STATE_SLOT)
  if msg.sender == CHECKS:                                   // static relay re-entry (§5.10)
    if st & ANCHORED != 0: forwardIfAdmissible(st)           // static frame, eight-slot guard
    return 0xffffffff
  if st & (MODE_PQ | UPGRADED) == 0:
    try this.decodeValidation(2, emptyBytes, signature, hash) returns (a,b,c):
      if a == 1: return 0x1626ba7e
    catch: {}
  if st & ANCHORED != 0 && admissible(MODULE_SLOT):
    return relaySignature(msg.data, msg.sender)              // STATICCALL CHECKS; raw data/revert propagated
  return 0xffffffff
```

The split decodes the ordinary prefix using `GlauxCodec` parsers (`validUntil`, `CurveOpening`, and two `CurveSig`s): the boundary comes strictly from key kinds and grammatical lengths, never from searching for a valid suffix, with no pre-scan and no second grammar. `GlauxCodec` keeps its revert-only interface; the split and new productions live in `GlauxCodec` ([§5.6](spec-part-02.md#56-compact-calldata-format)). The birth self-call uses `SEL_INIT`, adding no thirteenth ABI function. `decodeValidation` returns three static `uint256` words (`96 B`); in the immutable core, no branch returns dynamic types or decodes revert data. In the wrappers, ABI argument encoding, copies, and memory allocation can exhaust the frame's gas, and ABI access to the tuple fields actually read by `validateUserOp` can revert before a caught call, as specified in [§7.3](#73-message-signatures). After successful ABI access, compact parsing and verification failures are caught by the base wrappers. ABI function arguments must pass ABI dispatch and, in `validateUserOp`, ABI reading of accessed tuple fields ([§7.3](#73-message-signatures)); codec negative tests govern compact `bytes` inside the arguments. A `CALL` with `callvalue > 0` to the `view` function lies outside admitted inputs ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)): the wrapper non-revert rule applies over the admitted ABI domain above (not to dispatch-rejected ABI calldata or `CALL` with value to `view` or `nonpayable` functions), and neither converts `view` to `payable` nor introduces an alternative ABI dispatcher.

```text
execute4337(expectedConfig, expectedUpdateNonce, Calls):   // SEL_EXEC4337
  st = sload(STATE_SLOT)
  require msg.sender == ENTRYPOINT else BadState

  // MODE_PQ set: closed; execution after MIGRA uses a module selector (§6.5)
  require st & (ANCHORED | LOCK | MODE_PQ | UPGRADED) == ANCHORED else BadState
  parse expectedConfig, expectedUpdateNonce, Calls
  require end == calldatasize else BadEncoding
  require expectedUpdateNonce == updateNonce(st) else BadConfig
  checkCommitment(st, expectedConfig)  // ANCHORED implies ROTATED: current commitmentHigh
  runCalls(stopOnPq = true)           // checks above precede EVERY effect of this userOp
    // before call i > 0: require sload(STATE_SLOT) & MODE_PQ == 0 else BadState
```

- Format, key, signature, or opening errors during validation—including backend failure—return `validationData = 1` without propagating parse or verification reverts. Callers other than `ENTRYPOINT` also receive `1` and trigger no prefund. The `validUntil` window is enforced by EntryPoint before execution (`validUntil == 0` yields `Expired` in mode `1`, caught to `1`). With `UPGRADED` set, or with `MODE_PQ` set and an admissible module, the `LOCK`-preservation exception of [§7.3](#73-message-signatures) applies: if the module returns from `validateUserOp` with `LOCK` differing from its entry value, the account reverts with `BadState()` instead of returning `validationData`.
- `execute4337` checks configuration at entry before any `CALL`. The active quorum at entry authorizes the entire batch; deliberate key changes inside the batch do not invalidate later calls in the same signed batch, while invalidating other `UserOperation`s validated against the prior configuration. `MIGRA` is the exception: curve keys never authorize a call after it. Before each call after the first, `execute4337` re-reads `STATE_SLOT` and reverts with `BadState()` if either `MODE_PQ` or `UPGRADED` is set, so a batch whose earlier call migrated or upgraded the account, directly through `SEL_MIGRA` or through a callee that submits it, reverts entirely. A batch whose last call migrates or upgrades can complete. Native and PQ spends do not apply this check: they hold `LOCK`, which already refuses `SEL_MIGRA` during their calls.
- Required bundle-invalidation integration test (`pending`): if EntryPoint validates operations `A` and `B` against `(c0, u0)` and `A` calls `SEL_CONFIG` advancing to `(c1, u1)`, `B` executed afterward MUST fail with `BadConfig()` even though both of `B`'s signatures passed validation (and if `A` executes `MIGRA`, `B` fails with `BadState()` whether or not a module is installed, per [§6.4](spec-part-02.md#64-migra)). Returning to the same `c` with a different `updateNonce` also fails.
- Validation reads account storage and, only for valid birth, writes `STATE_SLOT` and `PQ_ROOT_SLOT`; `P-256` verification uses the permitted precompile. Live ERC-7562 simulation remains `pending`.
- The ERC-4337 nonce belongs to EntryPoint; `execute4337` neither increments nor stores the account's native spend nonce at the end. A batch may include `REPLACE` via self-call to `SEL_CONFIG` or a valid native spend. Self-calls in `Calls` may carry positive value per [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces) without value-based rejection or altering operation rules. `execute4337` does NOT hold `LOCK` across the batch so these paths work: each native spend uses its own `LOCK`, and reentering `execute4337` with `LOCK` already set reverts with `BadState()`. No stale copy of `st` is written back upon return.
- Execution does not re-verify signatures: `expectedConfig` and `expectedUpdateNonce` provide the enforceable binding without requesting another user confirmation. The gas and calldata impact of parsing, the additional `34 B`, and the checks MUST be measured and remains `pending` (before and after 1–2 rotations and in the bundled `A/B` sequence, [§4.3](spec-part-01.md#43-continuous-integration-measurements)).
- Unanchored clones (`st == 0`) fail validation and execution before any economic effect, EXCEPT atomic birth in validation: `userOp.signature = ordinary signature || BirthSegment` ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)), exact consumption, with empty `initCode`. When `BirthSegment` is absent, ordinary signature length is unchanged. The non-static self-call to `SEL_INIT` executes steps 1–8 of [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs); failure is caught, rolls back its writes, and yields `validationData = 1`. On an already-created account, a trailing `BirthSegment` is tolerated if complete and `create2Address(H.c) == address(this)` (no re-verification or writes, permitting concurrent third-party birth delivery). Because `userOp.signature` is outside `userOpHash`, replacing `BirthSegment` can only substitute another valid birth for the same address (already permissionless, [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)), whereas removing it fails validation. Putting `SEL_INIT` at the start of `Calls` does not substitute for initial validation. Factory and native paths apply [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs); pre-deployed clones (`AA10`) use validation-time birth. EVM execution feasibility does not imply mempool admission (bounded below). Validation gas, bundler limits, and live ERC-7562 simulation remain `pending` (the release freeze records EIP-170 measurements. See the [candidate contract sizes](../evidence.md#candidate-contract-sizes)).

**ERC-4337 normative admission limit:** Account creation with `m >= 1` is NOT admissible to the canonical ERC-4337 mempool under ERC-7562 `LIM-010` (`MAX_USEROP_SIZE = 8,192 B`) and `LIM-060` (`MAX_VERIFICATION_GAS = 500,000`). A `PqPair` occupies `15,778 B`, and a single `SLH-DSA-SHA2-128s` verification observed in the historical reference corpus already consumes at least `812,127` gas before parsing and ordinary authorizations; even at `m = 1`, `LIM-060` alone disqualifies mempool admission without needing to invoke the byte limit for one signature. Creation with post-quantum proofs uses the native `GlauxEntry` path inside the first spend. For `m = 0`, full `UserOperation` assembly, all key kinds and lengths, verification backends, self-call behavior, and tracer execution remain `pending` verification. A successful EVM simulation does not establish mempool admission, and private bundler submission neither reduces gas nor guarantees availability. Pre-deployed clones (`AA10`) with `m >= 1` use native `GlauxEntry`, while `m = 0` follows the two-state recovery in [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs). `OP-020` rejects an internal OOG during validation even when caught by the wrapper, and `OP-012` prohibits `gasleft()` not immediately followed by `CALL` in validation (no `gasleft() - reserve` cap in the validation frame; the gas guard of [§7.1](#71-native-spending) reads `gasleft()` only during execution, where ERC-7562 validation opcode restrictions do not apply). Qualification MUST test EVM execution and canonical mempool admission as distinct outcomes. Provide traces of clone `DELEGATECALL` and storage attribution for every branch, including birth and decoder, in the native ERC-7562 tracer and at least one other target bundler. These simulations remain `pending`.

### 7.3 Message signatures

`isValidSignature(bytes32,bytes)` is nonpayable and retains selector `0x1626ba7e` and the standard `bytes4` return. A base copy in classical mode first checks the classical quorum. If it does not return the magic value, an anchored copy with an admissible module routes through `GlauxChecks.relaySignature(msg.data, msg.sender)`. The pinned checks contract makes a `STATICCALL` back to the account with the original calldata followed by `bytes20(originalSender)`. The re-entry skips classical checks and delegates in static context. It may run under `LOCK` in static context (with all eight guarded values unchanged because `STATICCALL` forbids state writes, subject to the locked base or upgraded return guard in [§5.10](spec-part-02.md#module-frame-return-guard)). The module sees `CHECKS` as the immediate caller and can read the original sender from the suffix without altering the decoded `signature`. A missing anchor or inadmissible route returns `0xffffffff`. [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)

On the unupgraded classical path:

- Returns `0x1626ba7e` iff `MODE_PQ` and `UPGRADED` are clear, `ANCHORED` is set, the signature is well-formed, `validUntil != 0` and `block.timestamp <= validUntil`, the commitment matches, and `currentPair(opening, wrap(MESSAGE_TYPEHASH, chainId, hash, validUntil))` succeeds (a `kind = 4` voter signs the readable `GlauxMessageVote` struct with `chainId = block.chainid`, [§5.7](spec-part-02.md#57-signature-domains)).
- The wrapper calls `decodeValidation` via `STATICCALL` with a generic `catch`, using the module relay above if the classical check fails and a module is admissible. Otherwise it returns `0xffffffff`. Under `STATICCALL` or `CALL` with `callvalue == 0`, it never reverts except on OOG of its own frame; a `CALL` with `callvalue > 0` reverts at dispatch because the function is `nonpayable` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)).
- Uncreated account or zero-state clone: use ERC-6492 with full birth simulation (never an exemption from birth proofs), passing the `GlauxEntry` factory and full birth calldata ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)) via `eth_call`, with no on-chain gas fee for the simulation.
- Declared residual risk: a signed ERC-1271 message leaves no spend-nonce trace; clients MUST present ERC-1271 signing as an authorization action rather than a harmless gesture.

**Wrapper non-revert property and declared exception:** Classical parser and predicate failures caught by the wrapper yield the usual negative ERC result. When a wrapper delegates to a module, the module must satisfy the interface obligations for return values and reverts. The immutable wrapper propagates raw success or revert data after enforcing the eight-slot guard. ERC-1271 delegation always executes in static context. ABI dispatch failures and wrapper-frame out-of-gas remain possible. [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)

**Required wrapper and decoder verification (`pending`):**
- Every truncation/extension, out-of-domain key kind or length, inconsistent opening, false signature, or missing/reverting/malformed-returndata backend MUST return `1` (`validateUserOp`) or `0xffffffff` (`isValidSignature`), explicitly including `hex"0000000001e0"`. The same non-reverting outcome applies to every `kind = 4` negative of [§5.7](spec-part-02.md#57-signature-domains): a blind `GlauxAuthorize` envelope, a single mutated struct field, a swapped `voterIndex` or `voterSlotHash`, or a domain carrying `chainId`. `validUntil == 0` fails both; an expired `validUntil` populates the expiration field in ERC-4337 `validationData` and returns `0xffffffff` in ERC-1271. Positive cases MUST match an independent oracle, and external decoder calls MUST perform zero writes, events, or value transfers. Caught internal OOG produces a negative on-chain outcome if residual gas suffices (while `OP-020` still rejects in the mempool); wrapper-frame OOG may revert, with no promise that EIP-150 `1/64` residual gas suffices.
- Decoder (`decodeValidation`) own domain: `mode` in `3..255` reverts with `BadEncoding()`; `mode == 2` with non-empty `callData` reverts with `BadEncoding()`; `mode` `1` or `2` at zero state or with `MODE_PQ` or `UPGRADED` set reverts with `BadState()`; `mode == 1` with `LOCK` set reverts with `BadState()`—always with zero writes, events, or balance changes. For `isValidSignature` and `decodeValidation`, ABI offsets or lengths extending past `calldatasize` revert in the dispatcher with zero effects; `CALL` with value to `view` or `nonpayable` entrypoints reverts at dispatch ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)).
- For `validateUserOp`, let `L = calldatasize`. The ABI dispatcher requires `L >= 100` (selector and three words), `t = uint256(calldata[4:36]) <= 2^64 - 1`, and `4 + t + 288 <= L` in exact mathematical arithmetic; the nine head words of `PackedUserOperation` start at `4 + t`. Failing any condition reverts before the body for all callers. A misaligned `t` overlapping the outer head or preceded by a gap is admitted if all three conditions hold. The dispatcher does not follow internal offsets of `initCode`, `callData`, `paymasterAndData`, or `signature` (relative to `4 + t`), does not read their lengths, and does not require ordered/disjoint tails or exact consumption; a high-bit-set internal offset alone does not revert at entry.
- With an admitted head and sufficient gas, any caller other than `ENTRYPOINT` receives `abi.encode(uint256(1))` with zero prefund, writes, events, or field decoding, even with `callvalue > 0`. On an upgraded copy, forwarding follows [§8.1](#81-upgrade-requirements) items 3–4 and the caller check in `A` ([§7.2](#72-erc-4337-spending)); for inadmissible `A`, the core responds. For `ENTRYPOINT`, the steps of [§7.2](#72-erc-4337-spending) apply: offsets of ignored fields (`initCode`, `paymasterAndData`) do not invalidate the call, whereas ABI tail access for read fields (`callData`, `signature`) can revert in the wrapper before the self-call (without preventive scanning of all four tails, as `EntryPoint v0.7` encodes canonically). If tail access yields `bytes`, a failed split returns `1` before prefund; after a successful split, the final branch may attempt prefund even when returning `1`. Tests MUST exercise identical bytes from both an external caller and `ENTRYPOINT`, requiring revert and zero effects on rejected heads, and separately mutating internal offsets and lengths with `missing == 0` and `missing > 0` to distinguish ignored fields, failed ABI reads, failed splits, and final validation.

### 7.4 Key replacement and deferred delivery

Two current curve keys vote each on its prior seat. The candidate key signs the base `CONFIG` digest for registration. A `kind = 4` key signs readable EIP-712 typed data instead ([§5.7](spec-part-02.md#57-signature-domains)): `GlauxConfigVote` as a `REPLACE`/`ADD`/`REMOVE` voter, `GlauxReserveConfigVote` as an `INIT_RESERVE` voter, `GlauxModuleConfigVote` as an `OP_SET_MODULE` voter, and `GlauxConfig` as a candidate.

```text
applyUpdate(st, p, currentPqRoot, selector) returns (st', p', pqRoot'):
  require st & (LOCK | MODE_PQ | UPGRADED) == 0 else BadState
  require st & ANCHORED != 0 else BadState
  (o, p) = openCurve(p); checkCommitment(st, o.c); parse s0, s1
  parse op, j, pqRoot, oldSalt, newSalt
  require op in {REPLACE, ADD, REMOVE, INIT_RESERVE, OP_SET_MODULE} else BadEncoding  // reserve init rule (§6.2)
  if op == OP_SET_MODULE: require selector == SEL_CONFIG else BadEncoding
  require keccak256(0x11 || pqRoot || oldSalt) == o.X else BadConfig
  require pqRoot == currentPqRoot else BadConfig
  h' = copy(o.slotHashes); n' = o.n; pqRoot' = pqRoot
  REPLACE: require j < o.n else BadEncoding; n' = o.n
  ADD: require o.n == 3 && j == 3 else BadEncoding; n' = 4
  REMOVE: require o.n == 4 && j == 3 else BadEncoding; n' = 3
  REPLACE/ADD:
    parse newKind, newKey, possessionSig
    require newKind in {1,2,3,4} else BadEncoding
    if newKind in {3,4}: require newKey != 0 else BadConfig
    newH = slotHash(newKind, newKey)
    Compute also the slotHash of the same newKey bytes under the twin kind (1<->2, 3<->4).
    For every k != j among existing seats: if h'[k] equals newH or the twin hash, revert Duplicate.
    h'[j] = newH; subject = newH
  INIT_RESERVE: require j == 0 else BadEncoding  // reserve init rule (§6.2)
  REMOVE: h'[3] = 0; subject = 0
  OP_SET_MODULE:
    require j == 0 else BadEncoding
    parse module, moduleCodeHash, initPolicyHash; require exact end else BadEncoding
    require validModuleTriple(module, moduleCodeHash, initPolicyHash) else BadConfig
    subject = keccak256(abi.encodePacked(module, moduleCodeHash, initPolicyHash))
  INIT_RESERVE: // reserve init rule, from m < 2 only; opening is against CURRENT root, including inside a batch
    P = parse canonical PqOpeningOld; W = parse newKeyIds
    require root(P) == pqRoot else BadConfig
    V = P.keyIds
    require distinctNonzero(V) && m(V) < 2 else BadConfig
    require every i with V[i] != 0 has W[i] == V[i] else BadConfig
    A = increasing indices i with V[i] == 0 && W[i] != 0
    require A not empty && distinctNonzero(W) else BadConfig
    require P.epoch < 2^32 - 1 else Overflow
    newEpoch = P.epoch + 1; pqRoot' = root(newEpoch,W); subject = pqRoot'
  require updateNonce(st) < 2^16 - 1 else Overflow
  un = updateNonce(st) + 1
  INIT_RESERVE: parse exactly ReserveProofs(A) else BadEncoding // full 128s proofs (§6.2)
  d = wrap(CONFIG_TYPEHASH, un, op, j, subject, newSalt)
  require currentPair(o,d) else BadAuth  // votes over PRE-state o.slotHashes[i0] and o.slotHashes[i1]; never h', even when j votes
                                         // kind 4 voter: GlauxConfigVote (op 1..3) or GlauxReserveConfigVote (op 4,
                                         // oldPqRoot = pqRoot, newPqEpoch = newEpoch, newKeyIds = W), or GlauxModuleConfigVote (op 5), §5.7
  REPLACE/ADD: require verify(newKind, newKey, d, possessionSig) else BadAuth  // kind 4: eip712 of GlauxConfig, §5.7
  INIT_RESERVE: // full 128s proofs (§6.2)
    for i in A:
      require proof.index == i else BadEncoding
      dk = wrap(PQRESERVEKEY_TYPEHASH, d, pqRoot, pqRoot', uint8(i), W[i]) // structural binding: §5.7; cryptographic qualification pending
      require keccak256(proof.pk) == W[i] else BadAuth
      require slhVerify(proof.pk, dk, proof.sig) else BadAuth // infrastructure failure: BadState
    emit PqChanged(newEpoch,W)
  X' = keccak256(0x11 || pqRoot' || newSalt)
  c' = keccak256(0x10 || n' || h'[0..n'-1] || X')
  OP_SET_MODULE:
    nextEpoch = uint32(sload(MODULE_SLOT) >> 160) + 1   // bounded by updateNonce <= 65,535; unchecked
    store MODULE_SLOT = pack(module, nextEpoch)
    store MODULE_HASH_SLOT = moduleCodeHash
    store INIT_POLICY_SLOT = initPolicyHash
    emit ModuleChanged(nextEpoch, module, moduleCodeHash, initPolicyHash)
  emit KeyChanged(un, op, j, subject, newSalt)
  REPLACE/ADD: emit Discover(subject)  // LOG2(0, 0, DISCOVER_TOPIC, subject), §7.10; none for REMOVE and INIT_RESERVE
  return (withCommitment(st + (1 << 40), c'), p, pqRoot')
config():
  (st', end, root') = applyUpdate(sload(STATE_SLOT), 4, sload(PQ_ROOT_SLOT), SEL_CONFIG)
  require end == calldatasize else BadEncoding
  sstore(STATE_SLOT, st'); if root' != sload(PQ_ROOT_SLOT): sstore(PQ_ROOT_SLOT, root') // only op=4 changes it
updateAndSpend():
  st = sload(STATE_SLOT); root = sload(PQ_ROOT_SLOT)
  for each of k parsed blocks: (st,p,root) = applyUpdate(st,p,root,SEL_UPDATE_SPEND)
  // each block receives the resulting root of its predecessor
  check final spend as in §7.1 against the final st
  if root != sload(PQ_ROOT_SLOT): sstore(PQ_ROOT_SLOT, root)
  execute spend with LOCK using final st; nonce increments only as in §7.1
  any parse/auth/CALL failure reverts all writes and events
```

#### Classical module configuration (`OP_SET_MODULE = 5`)

```text
SEL_CONFIG(4)
|| CurveOpening || CurveSig0 || CurveSig1
|| 0x05 || 0x00 || pqRoot(32) || oldSalt(32) || newSalt(32)
|| module(20) || moduleCodeHash(32) || initPolicyHash(32)
```

The tail after `UpdateFields` is exactly 84 B. Revocation uses 84 zero bytes. The index is zero. This operation is valid only on `SEL_CONFIG` and reverts with `BadEncoding()` at any position in `SEL_UPDATE_SPEND`. It advances the classical `updateNonce` and commits `newSalt` while preserving the curve seats and PQ root. The classical `uint16` update counter bounds `oldEpoch`, so `nextEpoch = oldEpoch + 1` is unchecked and has no separate `Overflow` branch. Kinds 1–3 sign `VOTE_TYPEHASH` over the wrapped `CONFIG_TYPEHASH` digest with `subject = keccak256(abi.encodePacked(module, moduleCodeHash, initPolicyHash))`. Kind 4 signs `GlauxModuleConfigVote` under the account's EIP-712 domain ([§5.7](spec-part-02.md#57-signature-domains)). No incoming possession proof is required.

The account writes the module address and `nextEpoch` to `MODULE_SLOT`, the code hash to `MODULE_HASH_SLOT`, and the policy hash to `INIT_POLICY_SLOT`. It emits `ModuleChanged(nextEpoch, module, moduleCodeHash, initPolicyHash)` first, then `KeyChanged(updateNonce, OP_SET_MODULE, 0, subject, newSalt)`. It emits no `Discover` logs. The signed configuration takes effect per network upon delivery.

- The message omits `chainId`: it is signed once and delivered on each network either immediately via `SEL_CONFIG` or lazily when the client chooses deferred delivery, except that `OP_SET_MODULE` must be delivered through standalone `SEL_CONFIG`. On a network lagging by `k` changes, up to `255` pending changes can be replayed in order inside one spend (`SEL_UPDATE_SPEND`); longer backlogs are delivered across multiple `SEL_CONFIG` or `SEL_UPDATE_SPEND` calls.
- A signing seat may replace itself; the new key does not count as a signer of its own admission.
- Expected gas: historical prototype key change `59,596` gas (`DC B`, `historical-measurement`, before adding the PQ anchor read and core split, so no longer a valid total estimate) vs historical Safe `87,726` gas; deferred-delivery replay benchmarks are specified in [§4.3](spec-part-01.md#43-continuous-integration-measurements).
- Errors: `BadState`, `BadEncoding`, `BadConfig`, `Duplicate`, `Overflow`, `BadAuth`.
- Events per block, in order: `REPLACE` and `ADD` emit `KeyChanged`, then exactly one `Discover(subject)` for the newly installed key; `REMOVE` emits `KeyChanged` only; `INIT_RESERVE` emits `PqChanged`, then `KeyChanged`, and no `Discover`. `OP_SET_MODULE` emits `ModuleChanged`, then `KeyChanged`, with no `Discover`. In `SEL_UPDATE_SPEND`, block events appear in block order before any log of the final spend, and any failure rolls back all of them ([§7.10](#710-errors-and-events)).

#### Split-core execution of key-change blocks

The pseudocode above defines the logical operation and normative error order. In the three-contract immutable core ([§5.1](spec-part-02.md#51-components-and-addresses)), key-change blocks execute inside `GlauxCold` (`R`) in the clone's frame; here "the account" denotes `R` in that frame:

- For each block, the account applies the two `applyUpdate` state guards (`BadState()`) to the staged state, then calls `checkChange` ([§5.6](spec-part-02.md#56-compact-calldata-format), port 10) with the staged state, staged root, and block bytes; `GlauxChecks` executes from `(o, p) = openCurve(p)`.
- **`REPLACE`, `ADD`, `REMOVE`, `OP_SET_MODULE`:** `GlauxChecks` executes the remainder of the block through `c'` in a single `STATICCALL` per block, containing only the predicate (shape and signatures). Upon a valid return, the account re-reads the block via `GlauxCodec` parsers, recomputes `un`, `subject`, `h'`, `X'`, and `c'` from the parsed bytes, and compares all seven returned words against its own values; any mismatch reverts with `BadState()` (custody rule, [§5.6](spec-part-02.md#56-compact-calldata-format)). It then emits `KeyChanged` with its own values and, for `REPLACE` and `ADD` only, `Discover(subject)` with its own recomputed `subject`, and returns the staged state with `updateNonce + 1`, its own `c'`, the parsed block end, and the unchanged root. Reading `STATE_SLOT` and `PQ_ROOT_SLOT`, guards, state decisions, events, and storage writes remain in the account. For `OP_SET_MODULE`, the account also checks the exact tail, recomputes the module-triple subject, and writes the module record before emitting `KeyChanged`.
- **`INIT_RESERVE`:** Port 10 stops after `require j == 0` and returns `newSalt` and the prefix end. The account immediately re-reads `CurveOpening`, the two `CurveSig`s, and the fixed fields with the same parsers and repeats `checkCommitment(st, o.c)` (which cannot fail after port 10 succeeds). It compares `op`, `j`, `newSalt`, and the prefix end against port 10's return (`BadState()` on mismatch). It then calls `checkReserve` ([§5.6](spec-part-02.md#56-compact-calldata-format), port 7) from the parsed prefix end: `GlauxChecks` executes from `P = parse canonical PqOpeningOld` through `parse exactly ReserveProofs(A)`, including `updateNonce(st) < 2^16 - 1`. Upon valid return, the account re-reads `PqOpeningOld` and `newKeyIds`, recomputes `newEpoch`, `pqRoot' = root(newEpoch, W)`, and the block end, and compares them against the response. It computes `un` and `d = wrap(CONFIG_TYPEHASH, un, 4, 0, pqRoot', newSalt)` with its own values and checks `currentPair(o, d)`; for a `kind = 4` voter, it verifies the `GlauxReserveConfigVote` typed data built from its own `un`, staged root (`oldPqRoot`), `newEpoch`, `W`, and `newSalt` ([§5.7](spec-part-02.md#57-signature-domains)). Port 8 still receives `d`, so `PQRESERVEKEY` proofs sign the wrapped `CONFIG` digest unchanged. It then calls `checkReserveProofs` (port 8), where `GlauxChecks` executes the `for i in A` loop. Only after port 8 succeeds does the account emit `PqChanged(newEpoch, W)`, compute `X'` and `c'`, emit `KeyChanged` (no `Discover`), and return the staged state (all computed from parsed bytes). The `Overflow` guard on `updateNonce` remains in the account where `un` is computed (unreachable after `GlauxChecks` succeeds). A false proof or failed SLH backend is still detected only after a valid curve pair, preserving the logical error order.
- **`SEL_CONFIG`:** `R` verifies exact calldata consumption and writes `STATE_SLOT` and, if changed, `PQ_ROOT_SLOT`.
- **`SEL_UPDATE_SPEND`:** `R` reads `k`, applies the `k` blocks without writing storage, and returns the staged state, staged root, and cursor to `GlauxAccount` ([§5.1](spec-part-02.md#51-components-and-addresses)). The final spend is verified and executed in `GlauxAccount` against that staged state without calling `GlauxChecks` or `GlauxCold` ([§4.1](spec-part-01.md#41-measurement-method)). `GlauxAccount` writes the root (if changed) and the state. Before verifying and executing the final spend, `GlauxAccount` re-applies the full [§7.1](#71-native-spending) state guard—including `LOCK`—to the staged state (`BadState()` fail-closed).

### 7.5 Device replacement

Curve key rotation uses `REPLACE` (two current curve keys plus candidate possession proof, designed for one user confirmation that has not yet been verified on real signing devices, immediate spending, and deferred delivery across chains). Final gas costs remain `pending` measurement (`59,596` gas is only the historical prototype reference before the PQ anchor read, not the current build cost).

With a PQ quorum available (`m >= 2`), the reserve rotates via a certificate signed by the old device and a second PQ key (or two surviving PQ keys). With two fingerprints (`m = 2`), losing one permanently loses PQ quorum; with three or more (`m >= 3`), one key loss is tolerated. Old fingerprints remain authorized until the certificate is delivered. The new device signs the `PQCERTKEY` proof ([§7.7](#77-post-quantum-certificate-and-conservative-addition)) in the same session. Certificates and proofs MUST be preserved outside the signer; premature deletion can make the certificate and proofs unrecoverable if no delivered copy is available from chain history. PQ certificate costs are paid at delivery; creation proofs have their own separate cost.

A new device can replace a curve key with `REPLACE` and add its own reserve fingerprint with `op = 4` (`INIT_RESERVE`) as two consecutive blocks, batchable in the same `updateAndSpend` call under one user confirmation (the second block is signed by the two active curve keys *after* the first block). The actual number of hardware user gestures is `pending` verification, not a contract guarantee. Ordinary `REPLACE`, `ADD`, and `REMOVE` copy `pqRoot` unchanged; `op = 4` neither changes curve keys nor activates the fourth curve seat.

If the replaced device held the sole fingerprint `K`, `K` remains in its slot: curve keys cannot remove or move it. The new fingerprint `K'` can enter an empty PQ slot independently, leading to three possible outcomes that MUST all be disclosed:

1. **`K` remains available.** `op = 4` (`1→2`) produces `[K, K']`, giving `(K, K')` PQ authority. A certificate signed by `K` and `K'` can remove `K` only by installing a vector with at least two fingerprints, so a third available PQ key (with its proof) is required; until that certificate is delivered, `K` MUST remain available.
2. **`K` is lost or retired while the vector is `[K, K']`.** No pair can sign: certificates and `MIGRA` are impossible, and `op = 4` is closed because `m = 2`. The reserve has no recovery path on any chain where that `op = 4` is applied, and anyone can deliver it on other chains (the signed message omits `chainId`). The account remains usable with curve keys, cannot reach PQ authority, and has its upgrade channel ([§8](#8-code-upgrades)) closed, because every upgrade requires a `PqPair`. This is a declared protocol limit (two-fingerprint quorum loss reached via device replacement).
3. **`K` is already lost or about to be retired while `m = 1`.** Adding a single fingerprint produces outcome 2 (worse than adding none). Recovery remains open only while `m = 1`: a single `op = 4` (`1→3` or `1→4`) adding at least two new available fingerprints creates a signing pair among the new keys, after which a certificate removes `K`.

The contract does not distinguish these three cases: it accepts any `op = 4` conforming to the reserve initialization rule ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch)) without knowing whether `K` is available. That rule neither authorizes curve-based removal nor turns a lost fingerprint into a vote. From `m >= 2`, even adding into an empty slot requires a certificate; losing quorum does not reopen `op = 4`. The resulting client rule—at `m = 1`, never add a single fingerprint alongside an unavailable fingerprint, and never retire `K` before delivering the replacement certificate of outcome 1—is a user protection, not an on-chain account guarantee. Outcome 2 is a declared protocol limit.

Authorization blocks (`CONFIG`) and proofs are preserved and delivered in `updateNonce` order without `chainId` and without re-signing. State and authority are local to each network:

| Order / target chain state | Required behavior |
|---|---|
| Chain A received `0→1→2`; Chain B is at `0` or `1` | Chain B receives the missing `op = 4` blocks in order with identical `W`, `epoch`, `newSalt`, signatures, and proofs. Only afterward can it accept certificates or `MIGRA` for the resulting root. |
| Certificate or `MIGRA` signed on an `m >= 2` root arrives before the addition on Chain B | Rejected for non-current root (`BadConfig()`); no skipping, implicit initialization, or partial write. Deliverable after ordered catch-up without re-signing. |
| Two consecutive `op = 4` blocks (`0→1` and `1→2`) | The second opens the intermediate root, epoch, and commitment. Reversing them or reusing the prior opening fails. |
| `op = 4` arriving after a certificate on the same history | A certificate presupposes `m >= 2`, so `op = 4` fails; no reconstruction converts it into an ordinary update. |
| `MIGRA` already applied on the chain | Any `op = 4` fails with `BadState()`, like all curve updates. On a lagging chain, `MIGRA` does not take effect until delivered there. |
| `REPLACE`/`ADD`/`REMOVE` after quorum, before certificate/`MIGRA` | Preserve `pqRoot`: opening reconstruction in [§6.3](spec-part-02.md#63-deferred-post-quantum-certificate) applies, and `MIGRA` with `PqOpening` remains independent of curve configuration. |
| Two conflicting additions from the same state signed for different chains | No implicit merge. Each branch checks root, epoch, nonce, and proofs; signatures do not establish cross-chain consensus, and conflicting accepted changes carry declared divergence limits. |

The rule that "curve changes do not touch `pqRoot`" is restricted to ordinary changes (`REPLACE`, `ADD`, `REMOVE`); `op = 4` is the explicit exception. It does not invalidate a `MIGRA` validly authorized on the current state, because `MIGRA` requires `m >= 2` where `op = 4` is closed. A `MIGRA` pre-signed on a future root is deliverable only after its preceding history, not on a lagging chain, and a subsequent PQ certificate can still supersede it per [§6.4](spec-part-02.md#64-migra) (so `MIGRA` MUST be signed on the root resulting from pending certificates).

Clients MUST NOT rewrite `op = 4` authorizations to bypass a certificate: `W`, `epoch`, the old root bound by proofs, and `subject` MUST remain those originally authorized (opening reconstruction in [§6.3](spec-part-02.md#63-deferred-post-quantum-certificate) does not permit altering this content). No combined ABI merges certificates and additions: first run existing configuration/`updateAndSpend` paths, then `pqCert`/`MIGRA` (which can carry leading certificates).

Recovering from outcome 2 requires spending via curve keys and creating a new account to regain PQ protection. Clients MUST warn before EVERY `op = 4` starting from `m = 1` that adds a single fingerprint (creating `[K, K']`, which has no reserve recovery if `K` is unavailable, regardless of what the client knows about `K`), and MUST warn before retiring `K` while the outcome-1 certificate remains undelivered; these warnings protect the user and do not constitute an on-chain account guarantee. No device replacement assumes curve-based PQ removal or mandatory `MIGRA`.

### 7.6 Fourth key addition and removal

- **`ADD`:** Permitted only when `n == 3`, targeting seat `3`, requiring two current signatures plus a possession proof of the new key. After `ADD`, every spend carries 4 seat hashes. Historical prototype reference for `DC` only (`historical-measurement`): `DC4` `65,239` vs `DC` `64,419` gas; other pairs and the current design require dedicated measurement ([§4.2](spec-part-01.md#42-operation-cost-comparison)).
- **`REMOVE`:** Permitted only when `n == 4`, removing seat `3` only, requiring two current signatures. To remove another seat (`0..2`): first `REMOVE` seat `3`, then `REPLACE` the target seat with the key that held seat `3` (two blocks, designed for one user confirmation; the actual number of device prompts is `pending` verification).
- `REMOVE` does not touch the PQ reserve vector: a fingerprint at position `3` remains.
- No path sets `n` to `2` or `5`. `ADD` gas is `pending` measurement (historical `DC4` measured an account created with 4 seats rather than `ADD`); an unverified `derived` estimate is one key change plus `32 B` before current-spec deltas, not a measurement of `ADD`.

### 7.7 Post-quantum certificate and conservative addition

#### Split-core execution

The pseudocode below defines the logical operation and normative check and error order. In the three-contract immutable core ([§5.1](spec-part-02.md#51-components-and-addresses)), the base body executes in `GlauxCold` (`R`) inside the clone's frame; here "the account" denotes `R` in that frame:

- The account reads `STATE_SLOT`, applies `require st & (LOCK | UPGRADED) == 0 && st & ANCHORED != 0 else BadState()`, reads `PQ_ROOT_SLOT`, and performs a single `STATICCALL` to `checkCertificates` ([§5.6](spec-part-02.md#56-compact-calldata-format), port 1) with the entire batch.
- `GlauxChecks` executes the remainder of the pseudocode for each certificate in order without pre-scanning the batch: opening (and `checkCommitment` on the staged state for `HashOpening`), full root equality and non-zero check, `newKeyIds` (`>= 2` non-zero, distinct), epoch `Overflow`, new root, `PqPair` grammar and authentication against the old vector, then for each new fingerprint in ascending position order, one `PqSig` (index -> `BadEncoding()`, key-hash binding -> `BadAuth()`, `PQCERTKEY` signature). Only then does it parse the next certificate, and only after the last certificate does it verify exact calldata consumption (`end == calldatasize`). A false signature fails before any later defect, including a truncated proof in the same or a following certificate.
- Each `emit` in the pseudocode prepares a record. Upon a valid return, the account re-reads the batch, recomputes every record, the final root, and (when `MODE_PQ` is clear) the final state, and compares them against the response; any mismatch reverts with `BadState()` (custody rule, [§5.6](spec-part-02.md#56-compact-calldata-format)). It then emits the `k` `PqChanged` events in record order and writes `PQ_ROOT_SLOT` and—only when `MODE_PQ` is clear—`STATE_SLOT` ([§5.5](spec-part-02.md#55-write-invariants)) using its own recomputed values. Zero partial effects occur, and reading `PQ_ROOT_SLOT` before grammar parsing changes no outcome.

```text
pqCert(st, p, currentPqRoot, inMigra) returns (st', p', newPqRoot):  // one certificate, standalone or MIGRA prefix
  require st & (LOCK | UPGRADED) == 0 && st & ANCHORED != 0 else BadState
  if inMigra || st & MODE_PQ != 0:                           // PqOpening only, no curve commitment
    P = openPq(p)
  else:                                                      // standalone with MODE_PQ off
    P = openHash(p); checkCommitment(st, P.c)
  require P.pqRoot == currentPqRoot && P.pqRoot != 0 else BadConfig
  // currentPqRoot starts at sload(PQ_ROOT_SLOT), then follows each accepted certificate
  parse newKeyIds; require at least 2 nonzero and no duplicate nonzero entries else BadConfig
  require P.pqEpoch < 2^32 - 1                               else Overflow
  newPqRoot = keccak256(0x12 || uint32(P.pqEpoch + 1) || newKeyIds)
  d = wrap(PQCERT_TYPEHASH, P.pqRoot, newPqRoot); require PqPair(d, P.keyIds) else BadAuth
  // Full 128s possession proofs for new fingerprints only
  for j = 0..3 ascending with newKeyIds[j] != 0 and newKeyIds[j] not in P.keyIds:
    q = parse PqSig; require q.index == j else BadEncoding
    require keccak256(q.pk) == newKeyIds[j] else BadAuth
    dk = wrap(PQCERTKEY_TYPEHASH, P.pqRoot, newPqRoot, uint8(j), newKeyIds[j]) // structural binding: §5.7; cryptographic qualification pending
    require slhVerify(q.pk, dk, q.sig) else BadAuth    // Pure SLH-DSA-SHA2-128s, empty context (§6.1); backend failure: BadState
  // no other PqSig follows: the next bytes are the next certificate, the MIGRA tail, or the end of calldata
  if P is a HashOpening:
    X' = keccak256(0x11 || newPqRoot || P.salt);  c' = keccak256(0x10 || P.n || P.slotHash || X')
    st' = withCommitment(st, c')
  else:
    st' = st                                                 // commitmentHigh is not maintained
  emit PqChanged(P.pqEpoch + 1, newKeyIds)
  return (st', p, newPqRoot)
  // standalone: require end == calldatasize; atomically commit PQ_ROOT_SLOT and, with HashOpening, the state
  // batch: stage both state and root; verify all transport before committing, revert all on failure
```

- Certificates also remain valid after `MIGRA` (for fingerprint renewal) using `PqOpening`. The full new root is written to `PQ_ROOT_SLOT` (together with `STATE_SLOT` when `HashOpening` is used); a new root MUST NOT be left solely in the 192-bit commitment.
- **Possession proofs for new fingerprints:** "New" means non-zero and absent from all four positions of the old vector. Grammar ([§5.6](spec-part-02.md#56-compact-calldata-format)): `CertOpening || newKeyId * 4 || PqPair || NewKeyProofs` in `SEL_PQ_CERT` and leading `SEL_MIGRA` certificates, where `NewKeyProofs` is one `PqSig` per new fingerprint in ascending position order with no count field. Any missing, extra, out-of-order, or non-new-index proof reverts with `BadEncoding()`. `PQCERTKEY_TYPEHASH` ([§5.7](spec-part-02.md#57-signature-domains)) uses the standard wrap without `chainId` or expiration, binding `subject = newKeyIds[j]`. A possession proof does not authorize a certificate, `MIGRA`, spend, module, or birth; the new key does not count as a signer of its own admission. A fingerprint that only changes position requires no possession proof. Combined with [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs), every non-zero fingerprint in every installed vector has produced a valid on-chain SLH-DSA signature.
- `INIT_RESERVE` follows the reserve initialization rule ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](#74-key-replacement-and-deferred-delivery)): from `m < 2`, conservative additions only with `PQRESERVEKEY` proofs; from `m >= 2`, no `op = 4` even if quorum is lost. Final proofs appear in [§5.6](spec-part-02.md#56-compact-calldata-format) and separate costs in [§6.6](spec-part-02.md#66-post-quantum-cost-references).
- **Costs ([§6.6](spec-part-02.md#66-post-quantum-cost-references)):** Full measurement and disclosure status remain `pending` (creation disclosure is covered in [§4.3](spec-part-01.md#43-continuous-integration-measurements)). Derived analytical estimates for certificates with `r = 1/4` new fingerprints are `3,028,587` / `5,893,825` gas plus unknown `U`; `INIT_RESERVE` total gas is `pending` measurement, with a derived subtotal and USD figures documented in [§6.6](spec-part-02.md#66-post-quantum-cost-references), with no cost-disclosure exemption.

### 7.8 MIGRA spending and module replacement

#### Split-core and upgraded-account execution

The three pseudocodes below define the logical operations, check order, and errors. In the three-contract immutable core ([§5.1](spec-part-02.md#51-components-and-addresses)), base `migra` and `pqSetModule` execute inside `GlauxCold` (`R`) in the clone's frame, while base `pqSpend` executes entirely in `GlauxAccount` (`I`) without a cold jump or accessing `GlauxCold`.

In base paths, the account reads `STATE_SLOT`, applies the state guard (`BadState()`), reads `PQ_ROOT_SLOT` (and `MODULE_SLOT` for `pqSetModule`), and makes a single `STATICCALL` to `GlauxChecks` (`checkMigra`, `checkPqSpend`, or `checkPqModule`; [§5.6](spec-part-02.md#56-compact-calldata-format), ports 2–4). `GlauxChecks` executes every line between the guard and storage writes in order; pre-reading the anchor or module word changes no outcome (same-frame pre-state):

- **`migra`:** The certificate prefix follows [§7.7](#77-post-quantum-certificate-and-conservative-addition), using `PqOpening`. After the certificates the exact tail is `PqOpening(132) || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair(15778)`. The module triple is 84 B. The checks contract verifies the final root, `validModuleTriple`, and `PqPair` over the `MIGRA` digest. The account recomputes and compares the certificate records, final root, and all three module fields before emitting `PqChanged` for each included certificate and committing the transition in the pseudocode below.
- **`pqSpend`:** Runs entirely in `GlauxAccount` without cold jump or `GlauxCold`. `GlauxAccount` calls `checkPqSpend` via its bridge helper, recomputes `d_PQSPEND` over the parsed `Calls` and compares it against the response (`BadState()` on mismatch), writes `(st + 1) | LOCK` using the guarded `st`, executes `Calls` with the `minCallGas` guard before each `CALL`, propagates external reverts byte-for-byte, writes `st + 1`, and emits `Executed(d)` with its own `d`. Between the guard and `LOCK`, only the single `STATICCALL` to `GlauxChecks` occurs, so state cannot change.
- **`pqSetModule`:** Exact calldata is `SEL_PQ_MODULE(4) || PqOpening(132) || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair(15778)`. The checks contract verifies `validModuleTriple` and the signed epoch. The account compares `nextEpoch` and all three module fields to its own parsed values before writing and emitting `ModuleChanged`.

On an upgraded account, dispatch to `A` precedes the base guards. `A` applies the same checks in the account's context and in the same order (optionally calling `GlauxChecks`, [§5.6](spec-part-02.md#56-compact-calldata-format)). In upgraded `MIGRA` and `pqSetModule`, the PQ-scheme slots are `Q` and `H` ([§8.1](#81-upgrade-requirements)), and `Q` is passed to `checkPqModule`. Upgraded `MIGRA` starts with virgin `Q, H` and sets initial PQ epoch to `1` for a non-null module or `0` for a null module (replay fails before these assignments). `pqSetModule` rejects a saturated epoch with `BadState()` before adding `1`, including on removal. `INIT_POLICY_SLOT` must match the entry snapshot under the core guard. A replacement core must preserve that slot and qualify any replacement-specific policy handling. Neither operation touches `A`'s upgrade epoch (even if `7` or `2^32 - 1`). All digests, openings, certificate order, and events retain the base format.

```text
migra():
  st = sload(STATE_SLOT); currentRoot = sload(PQ_ROOT_SLOT)
  require st & ANCHORED != 0 && st & (LOCK | MODE_PQ | UPGRADED) == 0 else BadState
  parse k in [0,4] else BadEncoding
  for each of k certificates: (st,p,currentRoot) = pqCert(st,p,currentRoot,true)   // st unchanged
  P = openPq(p)                                                  // PqOpening only; no checkCommitment
  require P.pqRoot == currentRoot && currentRoot != 0 else BadConfig
  parse module, moduleCodeHash, initPolicyHash, PqPair; require end == calldatasize else BadEncoding
  require validModuleTriple(module,moduleCodeHash,initPolicyHash) else BadConfig   // §6.5; local code publication not required
  require PqPair(wrap(MIGRA_TYPEHASH,currentRoot,module,moduleCodeHash,initPolicyHash)) else BadAuth
  commit STATE_SLOT = st | MODE_PQ and staged PQ_ROOT_SLOT if certificates changed it
  (_, old) = unpackModule(sload(MODULE_SLOT))
  next = (old == 0 && module == address(0)) ? 0 : GlauxState.bumpEpoch(old)
  store MODULE_SLOT = pack(module, next)
  store MODULE_HASH_SLOT = moduleCodeHash
  store INIT_POLICY_SLOT = initPolicyHash
  emit Migrated(module, moduleCodeHash, initPolicyHash)

pqSpend():
  st = sload(STATE_SLOT)
  require st & ANCHORED != 0 && st & MODE_PQ != 0 && st & (LOCK | UPGRADED) == 0 else BadState
  parse validUntil, P = openPq, PqPair, Calls; require end == calldatasize else BadEncoding
  require validUntil != 0 && block.timestamp <= validUntil else Expired
  root = sload(PQ_ROOT_SLOT); require P.pqRoot == root && root != 0 else BadConfig   // no checkCommitment
  require nonce(st) < 2^40 - 1 else Overflow
  d = wrap(PQSPEND_TYPEHASH,root,chainid,nonce(st),validUntil,callsHash)            // root bound in digest
  require PqPair(d) else BadAuth
  sstore(STATE_SLOT,(st+1)|LOCK); runCalls; sstore(STATE_SLOT,st+1); emit Executed(d)

pqSetModule():
  st = sload(STATE_SLOT)
  require st & ANCHORED != 0 && st & MODE_PQ != 0 && st & (LOCK | UPGRADED) == 0 else BadState
  parse P = openPq, module, moduleCodeHash, initPolicyHash, PqPair; require end == calldatasize else BadEncoding
  root = sload(PQ_ROOT_SLOT); require P.pqRoot == root && root != 0 else BadConfig   // no checkCommitment
  require validModuleTriple(module,moduleCodeHash,initPolicyHash) else BadConfig
  require moduleEpoch < 2^32 - 1 else BadState
  nextEpoch = moduleEpoch + 1
  d = wrap(PQMODULE_TYPEHASH,root,nextEpoch,module,moduleCodeHash,initPolicyHash)
  require PqPair(d) else BadAuth
  store MODULE_SLOT = pack(module, nextEpoch)
  store MODULE_HASH_SLOT = moduleCodeHash
  store INIT_POLICY_SLOT = initPolicyHash
  emit ModuleChanged(nextEpoch, module, moduleCodeHash, initPolicyHash)
```

`validModuleTriple` is defined in [§6.5](spec-part-02.md#65-spending-after-migra). Module removal advances `nextEpoch`. After passing the [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces) state guard, forwarding evaluates the four module admissibility conditions of [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces) on every call, in order: `module != 0`, `module.code.length > 0`, `extcodehash(module) == moduleCodeHash`, and the three-byte code prefix (`EXTCODECOPY(module, 0, 0, 3)`, zero-padded on the right when the code is shorter than three bytes) not equal to `0xef0100`. A signed hash alone is insufficient. PQ signatures use the mode and context specified in [§6.1](spec-part-02.md#61-reserve-at-creation). The three counters unused by a path remain unchanged, and increments are subject to their own guards. Any failure rolls back all writes, leading certificates, events, and calls. After `MIGRA`, a standalone certificate uses `PqOpening` ([§7.7](#77-post-quantum-certificate-and-conservative-addition)). The base body rejects `LOCK` or `UPGRADED`. On an upgraded account, the core forwards `SEL_PQ_CERT` to admissible `A`, which requires `ANCHORED` set and `LOCK` clear and applies the certificate checks under [§8.1](#81-upgrade-requirements), items 3–4. Account-generated errors are strictly those in [§7.10](#710-errors-and-events).

**Registration without code inspection; refusal at forwarding:** `migra` and `pqSetModule` apply `validModuleTriple` to the signed triple and never read `module`'s code, code size, code hash, or code prefix. The triple is signed without `chainId`, so the same bytes must remain deliverable on every copy, including copies where `module` is not yet deployed or holds different code. Inspecting code at registration would make the outcome of one signed authorization depend on the state of each chain at delivery time. It would also give no assurance for later calls, because the code at `module` can change after registration (for example, through an EIP-7702 authorization on an account without code). Admissibility is therefore decided only at forwarding time by `forwardIfAdmissible` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). When the module is inadmissible, `forwardIfAdmissible` returns without delegating, and each port applies its fixed negative outcome:
- `NoModule()` on the unknown-selector branch at every `callvalue`, and on every known compact selector when `UPGRADED` is set (through `forwardModule`);
- `1` with zero prefund on `validateUserOp`;
- `0xffffffff` on `isValidSignature`.

This outcome is the same whether the module is zero, codeless, hash-mismatched, or an EIP-7702 delegation designator. A triple naming a delegation designator with the designator's own hash is thus stored by `migra` or `pqSetModule` but never executed. On a base copy, built-in `pqSpend` and `pqSetModule` remain available.

**Standard interfaces on a base copy after `MIGRA`:** While `UPGRADED` is clear, `SEL_PQ_SPEND`, `SEL_PQ_CERT`, `SEL_PQ_MODULE`, `SEL_PUBLISH`, and all other core selectors remain served by the immutable core with the guards above, and `decodeValidation` stays closed under `MODE_PQ | UPGRADED` (`BadState()`). `SEL_EXEC4337` reverts with `BadState()` on a migrated account. The module selected at native PQ birth, by `MIGRA`, or by `pqSetModule` additionally serves its own selectors through the `fallback` unknown-selector branch (including ERC-4337 execution with `ENTRYPOINT` as caller; `NoModule()` without an admissible module), `validateUserOp` (for `ENTRYPOINT`, `ANCHORED` set, `LOCK` clear; `1` with zero prefund otherwise), and `isValidSignature` (for `ANCHORED` set, including callbacks while `LOCK` is set; `0xffffffff` otherwise), each through the admissibility test, the per-frame state-mask check, and the core-slot transition check of [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces) ([§7.2](#72-erc-4337-spending), [§7.3](#73-message-signatures)). Replacing or removing the module with `pqSetModule` therefore also replaces or removes ERC-4337 and ERC-1271 service on that copy. Any module serving ERC-4337 or ERC-1271 after `MIGRA` inherits the non-write ERC-1271 obligation of [§8.1](#81-upgrade-requirements), item 4(g) (including callbacks while `LOCK` is set), the `ENTRYPOINT` caller discipline of [§8.1](#81-upgrade-requirements), item 4, the requirement to return with `LOCK` unchanged on every path, and the obligation not to execute a call that only the base curve validation authorized ([§6.5](spec-part-02.md#65-spending-after-migra), [§7.2](#72-erc-4337-spending)).

### 7.9 Recovery

- **Curve recovery:** With two valid keys out of three (or four), lost keys are replaced via `REPLACE` with deferred delivery on each network (gas is required on each target network). With only one valid curve key remaining, curve-based recovery is not possible.
- **Chain-based recovery without app history:** Requires the current configuration (seat hashes, PQ vector, salt) and signed update blocks for delivery to lagging chains:
  - `publishConfig(HashOpening)`: permissionless; callable by any sender, with or without `callvalue > 0` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). Verifies the opening against the commitment and full anchor, and emits `Configured(n, slotHashes[4], pqEpoch, keyIds[4], salt)` at most once per configuration state ([§5.4](spec-part-02.md#54-state-word)) on each copy. Exact check order (first failure determines the error):

    ```text
    publishConfig():                                          // SEL_PUBLISH || HashOpening
      st = sload(STATE_SLOT)
      1. require st & ANCHORED != 0                                         else BadState
         require st & LOCK == 0                                            else BadState
         // Base body. The upgraded dispatcher forwards publication.
      2. H = openHash(4); require H.end == calldatasize                     else BadEncoding
      3. checkCommitment(st, H.c)                                           // BadConfig
         require H.pqRoot == sload(PQ_ROOT_SLOT)                            else BadConfig   // also with m = 0
      4. key = publishKey(st, H.pqEpoch)                                    // §5.4
         require sload(PUBLISHED_SLOT) != key                               else Duplicate
      5. sstore(PUBLISHED_SLOT, key)
         emit Configured(H.n, padded(H.slotHashes), H.pqEpoch, H.keyIds, H.salt)
    ```

    On a base copy, `GlauxAccount` delegates `SEL_PUBLISH` to the pinned `GlauxCold` body. The publication body reads `PUBLISHED_SLOT` at step 4. Every delegated module frame snapshots it and requires it to match on return. Any failure writes nothing and emits nothing. A successful call writes only `PUBLISHED_SLOT` ([§5.5](spec-part-02.md#55-write-invariants)), emits `Configured` and no `Discover` log ([§7.10](#710-errors-and-events)), and returns empty data. `Duplicate()` means this copy already carries `Configured` for this state (clients read copy events instead of republishing). Errors: `BadState`, `BadEncoding`, `BadConfig`, `Duplicate`.
  - **Birth:** The `Configured` emitted by `initialize` ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)), including in ERC-4337 validation or via `GlauxEntry`, is not a publication and does not write `PUBLISHED_SLOT`. On a hybrid copy, the first `publishConfig` of the birth state succeeds and a second reverts with `Duplicate()`. Each copy has at most two `Configured` events for the birth state (`initialize` plus one `publishConfig`), and at most one for each subsequent state.
  - **`LOCK`:** The base body reverts with `BadState()` before parsing the opening. The upgraded dispatcher also rejects locked `SEL_PUBLISH`. A locked base module frame must preserve the publication key alongside the other seven guarded slots, while a locked upgraded frame preserves `PUBLISHED_SLOT` under the upgraded return guard ([§5.10](spec-part-02.md#module-frame-return-guard)).
  - **`MODE_PQ`:** Native `n = 0` birth leaves `ROTATED` clear and cannot publish through the base body. `MIGRA` without leading certificates does not alter configuration state. Until a certificate is applied inside `MIGRA` or with `MODE_PQ` set, curve commitment and root remain pre-`MIGRA`: `publishConfig` runs steps 1–5 as when `MODE_PQ` is clear and returns `Duplicate()` if already published before `MIGRA`. Once a certificate is applied inside `MIGRA` or with `MODE_PQ` set, the curve commitment is no longer maintained: step 3 fails with `BadConfig()` on that copy (whether using the prior `HashOpening` on the root comparison or a reconstructed `HashOpening` on `checkCommitment`), leaving `PUBLISHED_SLOT` unchanged. No new `Configured` snapshot is promised for states created under `MODE_PQ`.
  - **`UPGRADED`:** After the core checks anchoring and the lock, `SEL_PUBLISH` routes to the replacement core. Its return must preserve `PUBLISHED_SLOT`. Qualification of publication on that route is governed by [§8.1](#81-upgrade-requirements) item 4(f).
  - **Reading current PQ state (normative):** The client MUST read `pqRoot()` on the chosen network copy and derive `pqEpoch` and `keyIds[4]` from that account's `PqChanged` events in chain order (starting from `initialize`'s `Configured` vector if no `PqChanged` event exists). The client MUST recompute the root per [§5.3](spec-part-02.md#53-configuration-commitment) and verify equality against the full `pqRoot()` at the same chain state, fixing a block `B`, reading `pqRoot()` at `B`, and considering events up to `B` on the same chain history; it MUST NOT present any vector that mismatches the read root. This uses on-chain state and events alone without requiring a project server, a new `Configured` publication, or opening the curve commitment (subject to RPC chain-history availability and pruning).
  - `initialize` emits `Configured` at birth on every chain ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)), and clients MUST preserve this event and initial configuration. When `MODE_PQ` is clear, `publishConfig` provides a current snapshot once per unpublished configuration state; when `MODE_PQ` is set, it remains subject to the checks above and does not replace the PQ state reading procedure.
  - **Birth on a new chain:** Requires the full `BirthSegment` (`HashOpening`, `BirthCurveProofs`, and for every non-zero fingerprint, `BirthPqProofs`). If the account already exists on another chain, those bytes live in the transaction calldata carrying the birth `Configured` (or `initCode` / `userOp.signature` suffix), readable via `eth_getLogs` and `eth_getTransactionByHash` and deliverable without new signatures even after birth-key `REPLACE`. If the account was never created on any chain, recovery requires the preserved birth artifact or fresh birth signatures from every seat and every non-zero fingerprint.
  - **Discovery by curve key (normative for discovery clients):** `initialize` emits one `Discover(slotHash)` per birth seat, and every `REPLACE` and `ADD` emits one `Discover(subject)` for the installed key ([§7.10](#710-errors-and-events)). A client holding one curve key computes `slotHash(kind, key)` ([§5.3](spec-part-02.md#53-configuration-commitment)) for every kind under which the key may be registered (both sibling kinds `1↔2` or `3↔4` where applicable) and filters `eth_getLogs` by topics `[DISCOVER_TOPIC, slotHash]` over the full block range, without an address filter. Any contract can execute `LOG2` with `DISCOVER_TOPIC` and an arbitrary `topic1`, and module code reached by `DELEGATECALL` can emit such a log from an account address. Every log emitter is therefore an untrusted candidate. The client MUST NOT present a candidate as an account of the key, report its balances, or prepare authorizations for it until, at one fixed block `B` of the same chain history, all of the following hold:
    1. `eth_getCode(acct, B)` equals exactly the 52 B clone runtime `0x3615603257363d3d373d3d3d363d73 || I || 0x5af43d82803e903d91603057fd5bf35b00`, where `I` is the canonical `GlauxAccount` address of a qualified release ([§5.1](spec-part-02.md#51-components-and-addresses)).
    2. `eth_getStorageAt(acct, STATE_SLOT, B)` ([§5.4](spec-part-02.md#54-state-word)) has `ANCHORED` set and `MODE_PQ` clear. A non-zero word without `ANCHORED` does not qualify. Curve-key discovery MUST reject every candidate with `MODE_PQ` set at `B`, whatever its logs and its other storage show: under `MODE_PQ`, curve seats authorize nothing ([§6.4](spec-part-02.md#64-migra)), and module code installed by `MIGRA` or `pqSetModule` runs by `DELEGATECALL` in the clone's frame ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). That code can emit forged `Discover` and `Configured` logs from the account address, so steps 1 and 3 alone cannot tell such a candidate from a genuine account.
    3. The current configuration, reconstructed from the candidate's own `Configured`, `KeyChanged`, and `PqChanged` events up to `B` as specified in this section, passes `checkCommitment` against the state word read at `B`, its PQ root equals `pqRoot()` at `B`, and the queried `slotHash` occupies a current seat.

    A candidate failing any step is ignored. A `Discover` log of a key that has since been replaced or removed remains in history and fails step 3. A genuine classical `Discover` log must precede the authenticated transition to `MODE_PQ`. A `Migrated` log alone cannot prove that transition. When `MODE_PQ` is clear and the module address is nonzero, step 3 is the binding control. Reconstruct the verified classical configuration and accept only discovery emitted by the authorized birth, `REPLACE`, or `ADD` paths. Check the `OP_SET_MODULE` history to identify delegated frames whose logs can be forged. `MODE_PQ` is monotonic and never clears once set ([§11.3](spec-part-04.md#113-state-transitions)). So `MODE_PQ` clear at `B` means that no module installed by native PQ birth, `MIGRA`, or `pqSetModule` has run in the clone's frame up to `B`. If `UPGRADED` is also clear at `B` and the `moduleEpoch` field of `MODULE_SLOT` (bits 160–191) read at `B` is zero, no `OP_SET_MODULE` has been applied on that copy and no module has run there, and every `Discover`, `Configured`, `KeyChanged`, and `PqChanged` log of the candidate up to `B` was emitted by the immutable core. If `UPGRADED` is set, the replacement core activated under [§8](#8-code-upgrades) by two current reserve keys has served every compact operation other than `SEL_UPGRADE` since its `Upgraded` log and can emit any log; it must preserve these event semantics ([§8.1](#81-upgrade-requirements) item 4(f)). Curve-key discovery has no `MODE_PQ` branch: a client that needs to locate a post-`MIGRA` account uses its retained address or birth artifacts and reads its PQ state by the procedure above. That procedure does not make the account a curve-key discovery result.
  - `KeyChanged` carries `newSalt` and `subject`, and `PqChanged` carries the new vector; combined with `Configured`, configuration is reconstructed from an up-to-date chain and PQ state is verified as above. `Discover` logs carry no configuration data and are not an input to reconstruction. Signed blocks reside in transaction calldata indexed by events; client tooling extracts immutable authorizations and reconstructs openings for target chains per [§6.3](spec-part-02.md#63-deferred-post-quantum-certificate), verifying the full root (subject to RPC log-pruning limits). Unpublished certificates are absent from on-chain history and cannot be reconstructed from events or retired keys alone.

### 7.10 Errors and events

**Closed list of account-generated errors:** `BadState()`, `BadEncoding()`, `BadConfig()`, `BadAuth()`, `Expired()`, `Overflow()`, `Duplicate()`, `NoModule()`.

In the non-empty unknown-selector branch with `callvalue == 0`, when `LOCK` is set and `msg.sender != address(this)` the sole account-generated error is `NoModule()`, even with `MODE_PQ` set; that external branch terminates before accessing any module (a direct self-call `msg.sender == address(this)` on an anchored account still reaches `_forwardIfAdmissible`). Reverts from executed `CALL`s are propagated verbatim without truncation. The base ERC-4337 and ERC-1271 wrappers normalize compact parsing and verification failures via self-call. Upgraded accounts follow the direct module path and return checks ([§7.2](#72-erc-4337-spending), [§7.3](#73-message-signatures)).

`BadConfig()` covers semantic birth form and conservative reserve-initialization violations (`m >= 2`, non-growth, removal or movement, duplicates, false openings); vector/epoch canonicality and parsing errors yield `BadEncoding()`, false proofs yield `BadAuth()`, PQ backend infrastructure failures yield `BadState()`, and integer overflows revert with `Overflow()` before additions. `Duplicate()` signals duplicate curve keys (at birth [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs) or in `REPLACE`/`ADD` [§7.4](#74-key-replacement-and-deferred-delivery)) and a second `publishConfig` of the same configuration state on the same copy ([§7.9](#79-recovery)). No error leaves partial effects from a failed call, and `handleOps` atomicity separates validation from execution ([§11](spec-part-04.md#11-property-tests)).

External reverts propagated from module forwarding bubble verbatim. Upon return from a module delegation, any change to `LOCK` relative to its entry value produces an account-generated `BadState()` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)), overriding the module's return outcome and data—including on the ERC-4337 and ERC-1271 entrypoints when `UPGRADED` is set or when `MODE_PQ` is set with an admissible module ([§7.3](#73-message-signatures)).

**Events:**

```text
event Executed(bytes32 indexed digest) anonymous;                       // curve spend and PQ spend
event KeyChanged(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt);
event PqChanged(uint32 pqEpoch, bytes32[4] keyIds);
event Migrated(address module, bytes32 moduleCodeHash, bytes32 initPolicyHash);
event ModuleChanged(uint32 moduleEpoch, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash);
event Upgraded(uint32 epoch, address target, bytes32 codeHash);
event Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt);   // n = 3: slotHashes[3] = 0
event Discover(bytes32 indexed slotHash);                               // LOG2(0, 0, DISCOVER_TOPIC, slotHash); zero data bytes
```

**`Discover` locator log:** `DISCOVER_TOPIC = keccak256("Discover(bytes32)")`. The account emits every `Discover` as `LOG2(0, 0, DISCOVER_TOPIC, slotHash)`: zero data bytes, `topic0 = DISCOVER_TOPIC`, and `topic1 = slotHash` of a curve key ([§5.3](spec-part-02.md#53-configuration-commitment)). `Discover` is a locator only: it indexes the account under each curve key it installs so that a client holding one key can find the account with `eth_getLogs` ([§7.9](#79-recovery)). It authorizes nothing, enters no digest or commitment, and is never read on-chain. Emission is a closed list:

| Path | `Discover` logs | Position |
|---|---|---|
| Hybrid `initialize` (`SEL_INIT`), directly, through `GlauxEntry`, or in the `validateUserOp` birth self-call | exactly `n`: `Discover(H.slotHashes[i])` for `i = 0..H.n-1` in ascending slot order (`3` logs for `n = 3`, `4` logs for `n = 4`); the zero word `slotHashes[3]` of an `n = 3` birth emits none | immediately after `Configured` |
| `REPLACE` (`op = 1`) and `ADD` (`op = 2`) block, in `SEL_CONFIG` or `SEL_UPDATE_SPEND` | exactly `1`: `Discover(subject)`, where `subject = slotHash(newKind, newKey)` of the newly installed key | immediately after that block's `KeyChanged` |
| `REMOVE` (`op = 3`, zero `subject`) and `INIT_RESERVE` (`op = 4`, `subject` is a PQ root) block | `0` | — |
| Native PQ `initialize` (`SEL_INIT`, `n = 0`) and `OP_SET_MODULE` (`op = 5`) | `0` | — |
| `publishConfig` (`SEL_PUBLISH`) | `0`; its `Configured` does not repeat the birth `Discover` logs | — |
| Every other path: `SEL_SPEND`, final spend of `SEL_UPDATE_SPEND`, `SEL_EXEC4337`, `validateUserOp` and `isValidSignature` outside birth, `decodeValidation`, `SEL_MIGRA`, `SEL_PQ_SPEND`, `SEL_PQ_MODULE`, `SEL_PQ_CERT`, `SEL_UPGRADE` activation, reception, hooks, views, and the unknown-selector branch | `0` | — |

Ordering within one call (MUST):

- Hybrid `initialize`: `Configured`, then `Discover(H.slotHashes[0])`, …, `Discover(H.slotHashes[H.n-1])`; no other account event is emitted.
- Native PQ `initialize`: `Configured`, then `Migrated`, with zero `Discover` logs.
- One update block: `OP_SET_MODULE` emits `ModuleChanged`, then `KeyChanged`; `INIT_RESERVE` emits `PqChanged`, then `KeyChanged`; `REPLACE` and `ADD` emit `KeyChanged`, then `Discover(subject)`; `REMOVE` emits `KeyChanged` only.
- `SEL_UPDATE_SPEND`: the events of each block in block order, then the logs of the final spend (`Calls` target logs, then `Executed`) as in [§7.1](#71-native-spending).

The [§4.1](spec-part-01.md#41-measurement-method) hot paths (`SEL_SPEND`, ERC-4337, ERC-1271), `INIT_RESERVE`, `SEL_PUBLISH`, and PQ paths MUST execute no additional instruction for `Discover` (`REMOVE` evaluates one branch in `GlauxCold._curveChange`). Hybrid birth (`SEL_INIT`, including the `validateUserOp` birth self-call), `REPLACE`, and `ADD` carry the `Discover` gas declared in [§4.6](spec-part-01.md#46-derived-design-deltas). Any revert rolls back every `Discover` log of the reverted frame together with its other events and writes. Module code reached by `DELEGATECALL` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces), [§8](#8-code-upgrades)) runs at the account address and can emit arbitrary logs, including logs with `DISCOVER_TOPIC` and forged `Configured` logs. Such logs are outside this closed list. For modules on a PQ-mode account, the client verification rule of [§7.9](#79-recovery) rejects them because the account has `MODE_PQ` set; for a pre-`MIGRA` module installed by `OP_SET_MODULE`, recovery relies on signed history reconstruction in [§7.9](#79-recovery), step 3. For a [§8](#8-code-upgrades) replacement core activated while `MODE_PQ` is still clear (`UPGRADED` set), rejection cannot rely on `MODE_PQ` and instead relies on two-reserve-key activation authorization, [§8.1](#81-upgrade-requirements) item 4(f), and [§7.9](#79-recovery) step 3 reconciling logs from the `Upgraded` event onward against the authorized replacement core.

---

## 8 Code upgrades

The immutable core implements a user-authorized, PQ-only replacement channel. Two distinct current SLH-DSA reserve keys authorize each replacement, including before MIGRA when a usable reserve exists. Any submitter can deliver the signed authorization. The account address and clone stay fixed, and the protocol introduces no administrator.

`GlauxAccount` recognizes `SEL_UPGRADE` (`glaux.upgrade`) ahead of other fallback routes and passes the original calldata to `GlauxCold`. A missing tag or a tag outside `0x00` and `0x01` yields `BadEncoding()`. Tag `0x00` authenticates a core replacement through `GlauxCold` and commits activation in `GlauxAccount`. Tag `0x01` classifies and routes a PQ scheme payload under item 4(a). The wire grammar and signed digest are in [§5.6](spec-part-02.md#56-compact-calldata-format) and [§5.7](spec-part-02.md#57-signature-domains).

### 8.1 Upgrade requirements

1. **Cost measurement, disclosure, and urgent security fix criteria (`U1`–`U5`):**
   - For any number `h` of previously applied upgrades, on every supported network with precompile `0x100`, every ordinary path of the upgraded account—including ERC-4337, key changes, and deferred delivery, with no "initial account only" exemption—MUST be measured and compared against the Safe technical comparator with the same key count ([§4.2](spec-part-01.md#42-operation-cost-comparison): Safe ECDSA without WebAuthn, or Safe passkey with matching WebAuthn count). Annual usage profiles MUST be measured separately for Year 1 and Year 2 against the primary seed-phrase EOA comparator ([§4.4](spec-part-01.md#44-network-and-release-qualification)).
   - Every upgrade MUST measure and publicly declare its gas and USD cost delta per network and per operation against those comparators.
   - **Publication prerequisite:** Every module upgrade MUST complete the applicable qualification requirements in this section and the evidence checks in [§8.6](#86-qualification-tests-and-evidence) before publication. This prerequisite applies to urgent security fixes as well. Post-quantum operations without a Safe equivalent are measured and reported separately ([§4.3](spec-part-01.md#43-continuous-integration-measurements)) without exempting ordinary forwarded operations from measurement and disclosure.
   - **Closed definition of "urgent security fix" (`U1`–`U5`):** This classification applies to the security qualification of module releases. A module release—either a new upgrade target `A` (item 5) or a new PQ scheme `B` ([§6.5](spec-part-02.md#65-spending-after-migra), item 4)—is an urgent security fix if and only if ALL FIVE conditions `U1`–`U5` hold. Nothing else qualifies it (neither a "security" label, nor declared severity, nor analogy to another release); any condition lacking its required evidence fails:
     - **U1, reproduced defect:** The release fixes a defect `D`. A test reproduces `D` on `M0` (the last published module of the same role `A` or `B`, including one published as an urgent security fix, or the immutable base core if no module of that role has been published yet) and does not reproduce `D` on the release. `D` MUST have at least one impact from this closed list: (i) movement of funds without two valid current authorizations; (ii) change of keys, root, PQ scheme, or upgrade target without the authority required by [§7](#7-operations) or [§8](#8-code-upgrades); (iii) permanent lockup of funds (no spending path with two valid keys); (iv) acceptance of a false signature or replay. *Evidence:* the test, with its failure on `M0`, pass on the release, and declared impact.
     - **U2, exploitable or public:** `D` is exploitable against current state on at least one admitted network, or is public, or has already been exploited. *Evidence (one of):* the `U1` test executed from that network's state at a declared block; a dated public reference; network (`chainId`) and exploit transaction hash.
     - **U3, fix only:** The release contains ONLY the fix for `D` relative to `M0`. This applies equally on the first upgrade of a role when `M0` is the base immutable core: any module adaptation not originating from `D` is prohibited; only changes strictly required as technical dependencies for the fix of `D` to function are permitted. *Evidence:* the complete diff between `M0` and the release, with every change traced to `D`. When `M0` is the base core, justify line by line each change outside the fix itself as a technical dependency strictly required for the fix to work.
     - **U4, documented optimisation attempt:** Document the fee optimisations attempted within the time available for the urgent fix, or explain why an attempt was infeasible. *Evidence:* the written record and the cost measurements per network and operation required by item 6.
     - **U5, recorded release decision:** An explicit, dated release decision recorded prior to publication declares the urgency of that release and cites the evidence for `U1`–`U4`. *Evidence:* the dated decision record predating publication.
   - **Effects of urgent-fix classification:**
     - Urgency is a release-qualification property of a module `A` or `B`, NOT of the immutable core: no byte of `GlauxAccount`, `GlauxCold`, or `GlauxChecks` implements, reads, or distinguishes urgency. An urgent release is delivered with the exact same on-chain authorization (item 5 for `A`; `MIGRA` or `pqSetModule` for `B`), format, digests, and check order, and every other module qualification requirement still applies (item 4, [§8.6](#86-qualification-tests-and-evidence)). The evidence for all five criteria MUST be verified for each release before publication as urgent.
     - **Urgent-fix cost reporting:** At publication, declare the measured USD delta attributable to the fix for each network and operation, identify the comparison baseline, and track recovery of any increase through fee optimisation in the public milestones. Each subsequent release requires its own qualification and measurements.

2. **At most one additional forwarding hop:**
   - An upgraded account MUST have **at most one additional forwarding hop** relative to an un-upgraded account: `clone -> immutable implementation -> current module`. The module replaces the entire spend path rather than running after a full verification already performed by the implementation. Each subsequent upgrade replaces the target in the same slot: NEVER `old module -> new module`, and NEVER a list of modules to traverse. Signature-verifier calls needed for verification, `STATICCALL`s to `GlauxChecks` (including `classify`), and `DELEGATECALL`s from `GlauxAccount` to `GlauxCold` ([§5.1](spec-part-02.md#51-components-and-addresses)) are immutable-core split/verification steps, not module hops or version chains (`GlauxCold` and `GlauxChecks` addresses reside in immutable code, not in upgrade slots).

3. **Routing after activation:** On an upgraded account, the core replacement `A` receives known compact operations other than `SEL_UPGRADE` after the anchoring and lock checks. Compact ERC-4337 execution also checks the EntryPoint caller. Unknown calldata routes to `A` when anchored and either unlocked or called directly by the account itself (`msg.sender == address(this)`). ERC-4337 validation and ERC-1271 each retain their core admission rules, including the static signature relay. The views, receiver hooks, and `decodeValidation` remain in the immutable core. [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)

4. **Semantics of a qualified module:**
   - **(a) Storage and scheme routing.** Only the immutable tag `0x00` path may set `UPGRADED` or change the packed core target, epoch, or hash. In upgraded accounts, `MIGRA` and `pqSetModule` update the optional PQ scheme record in `PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT`. They preserve the core target and initialization policy slot, and use the same signed module triple format as base copies. The first core activation after MIGRA copies the earlier record verbatim to these scheme slots. Later activations preserve both scheme slots.
     - For tag `0x01`, `GlauxCold` passes the payload length and four-byte prefix to `GlauxChecks.classify` before the account checks value or state. Empty payloads and known account selectors fail with `BadEncoding()`. After classification, positive value is received and the call returns empty. With zero value, `GlauxAccount` requires `ANCHORED | MODE_PQ | UPGRADED` and a clear `LOCK`, then resolves the admissible scheme `B` using its own slots. Failure is `NoModule()`. The wrapper snapshots the core record for the return guard without calling or checking the admissibility of `A`. One delegation passes the inner bytes to `B` with the original caller.
     - A qualified `B` binds two current seats, account, root, chain, nonce, expiry, and signed calls. Its spend writes only the state word, applies the normal lock and execution rules, and preserves the root and both routing records. Neither module may create a chain of upgrade targets.
   - **(b)** Require two distinct current seats for each movement of funds and each configuration change.
   - **(c)** Preserve the PQ fingerprints unless the specific reserve initialization or certificate rules authorize the change. [§6.2](spec-part-02.md#62-reserve-vector-and-epoch)
   - **(d)** Preserve permissionless delivery of PQ-authenticated MIGRA and a built-in SLH-DSA spend on upgraded copies. [§7.8](#78-migra-spending-and-module-replacement)
   - **(e)** Keep the outer upgrade selector under immutable-core control.
   - **(f)** Preserve the publication lock guard and qualify duplicate detection and event semantics under the immutable guard, which requires `PUBLISHED_SLOT` to match on return. [§7.9](#79-recovery)
   - **(g)** Provide ERC-1271 under the static relay and preserve the same result and static restrictions whether callers originally used `STATICCALL` or a zero-value `CALL`. Enforce ERC-4337 caller and stale-operation checks. [§7.2](#72-erc-4337-spending), [§7.3](#73-message-signatures)

   Each module executes in the account's context. The return guard compares the values specified in [§5.10](spec-part-02.md#module-frame-return-guard). Module qualification must also review reachable writes and transient state changes.

5. **Tag `0x00` activation (first and later upgrades):**
   1. `GlauxCold` requires an anchored, unlocked copy and enough bytes for the epoch and expiry. It reads the current core epoch `u` from the module record when upgraded, or takes `u = 0` on first activation. A maximum stored epoch yields `Overflow()`; `n <= u` yields `BadState()`. A zero expiry yields `BadEncoding()`; a past expiry yields `Expired()`. The full calldata must then have the exact tag-0 length.
   2. `GlauxCold` reads `initHash()` through the account and invokes the constructor-pinned checks contract. `GlauxChecks` parses the full opening and pair, checks the current full PQ root and reserve quorum, and authenticates the two votes. The wrapped `GlauxUpgrade` digest binds the account, destination, runtime hash, epoch, expiry, and full PQ root, with the reserved `curveConfig` field zero and no chain ID. [§5.7](spec-part-02.md#57-signature-domains)
   3. `GlauxCold` reparses the header and compares the returned target and hash. It rejects inadmissible targets, the account, its fixed implementation, the cold runtime, the checks contract, and another clone with the same runtime template. It then uses a 30,000-gas `STATICCALL` to `glauxCoreUpgradeLayout()` and requires exactly one word equal to `keccak256("glaux.coreUpgrade.layout.v1")`. A target or layout failure yields `NoModule()`.
   4. On first upgrade in PQ mode, `GlauxCold` preserves the old scheme record as described above. It installs the new target, epoch, and hash, sets `UPGRADED`, and emits `Upgraded(n, destination, codeHash)`. The current root, mode, and classical commitment are preserved. A lagging copy can accept any strictly newer epoch with current authorization, code, and time checks satisfied.

6. **Publication:** Publish the target runtime, exact hash, layout compatibility, full measurements, and independent qualification evidence before recommending activation. [§8.6](#86-qualification-tests-and-evidence)

### 8.2 Cost method and comparators

Safe maintains `proxy -> singleton`: its `SLOAD` and `DELEGATECALL` are already inside its measured execution frame (`historical-measurement`). Changing Safe's singleton updates that slot without introducing another forwarding hop. An EIP-1167 clone has an immutable target, so replacing that field cannot preserve the same address. Upgradability via a second hop is therefore an overhead measured on the upgraded glaux path against Safe's measured baseline.

Execution-only `derived` model (`pending` verification on future module code): first cold `SLOAD` = `2,100` gas, cold `DELEGATECALL` access = `2,600` gas. A minimal single-slot model (`2,100 + 2,600 = 4,700` gas) omits the separate expected-codehash read and guard instructions. Preserving [§5.4](spec-part-02.md#54-state-word) and [§6.5](spec-part-02.md#65-spending-after-migra) checks reads two cold slots, giving a forwarding budget of **`2 * 2,100 + 2,600 = 6,800` gas + `ε`**, where `ε` includes guards, copies, instructions, and subsequent warm accesses (cold module access is not charged twice, nor is `ε = 0` assumed). All sums below assume unchanged calldata (zero extra L1 share) and are `derived` execution-only components, NOT verified `p50` total channel costs; prices, blocks, and snapshot date follow [§4.1](spec-part-01.md#41-measurement-method).

| Component / scenario | Derived gas | Derived USD: Ethereum p50 / p90 / Base p50 / Arbitrum p50 | Basis |
|---|---:|---|---|
| Additional `SLOAD` | 2,100 | 0.000386078 / 0.003163068 / 0.000029536 / 0.000097567 | EVM cold `SLOAD` cost (`derived`) |
| Cold module access | 2,600 | 0.000478001 / 0.003916179 / 0.000036568 / 0.000120797 | EVM cold `DELEGATECALL` access (`derived`) |
| Minimal 1-slot model (without full guard costs) | 4,700 | 0.000864079 / 0.007079246 / 0.000066104 / 0.000218363 | `2,100 + 2,600` (`derived`) |
| Forwarding with separate expected-hash slot, plus `ε` | 6,800 | 0.001250157 / 0.010242314 / 0.00009564 / 0.00031593 | `2 * 2,100 + 2,600` (`derived`) |

### 8.3 Alternatives and estimated margins

**(i) Packing module address into `STATE_SLOT` (rejected / non-viable in current layout).** Packing the target into `STATE_SLOT` would save the target `SLOAD` (`2,600` gas without a separate hash read, or `4,700 + ε` with an expected-hash slot). However, [§5.4](spec-part-02.md#54-state-word) uses all 256 bits (`192` commitment, `40` spend nonce, `16` `updateNonce`, `8` flags), leaving no room for a 160-bit address. Overwriting commitment bits before `ROTATED` never applies to `ANCHORED` accounts because `initialize` sets `ROTATED`, using another slot saves no `SLOAD`, and truncating the commitment weakens collision resistance and cryptographic assumptions; the full expected codehash cannot fit in `STATE_SLOT` either. This option is rejected without altering commitment, anchor, or layout; reopening it would require layout parity, forced-collision, overflow, and pre/post-upgrade rotation tests across all indices, plus fresh review. The "ideal without hash" row below is a non-implementable counterfactual.

**(ii) Full replacement body (required architecture).** Separate slots and preserved guards, zero duplicate signature verification or nonce updates, and in-place target replacement preserve the account address and PQ authority while preventing hop accumulation. Without optimisations, dispatch overhead is `6,800 + ε` gas, yielding a negative execution-only margin against Safe ECDSA on Ethereum for `DC` and `DC4`; the full replacement path MUST be measured under [§8.6](#86-qualification-tests-and-evidence) and preserve the obligations of [§7](#7-operations).

**(iii) Historical prototype optimisations applied to (ii).** The lightweight `Executed` event and `via-IR` compilation are the only numeric estimates transferable from the historical prototype (`DC`: `-680` and `-629` = `-1,309` gas; `DC4`: `-704` and `-596` = `-1,300` gas; [§4.5](spec-part-01.md#45-cost-optimisations-considered)), measured separately in the prototype with unverified composition (`pending`). Because the lightweight event is already adopted in this specification, these reductions are relative to the earlier prototype, NOT an additional discount on the current design. For `WK` and `WW`, no specific measurements exist (`0` saving conservatively assumed). Assembly first-selector dispatch carries zero credited numeric saving without measurement; compact tail encoding remains excluded ([§4.5](spec-part-01.md#45-cost-optimisations-considered)) with no seat-parity trade-off; `via-IR` requires full differential parity ([§11.4](spec-part-04.md#114-independent-oracle-and-parity)); the lightweight event preserves digest and chain-recovery methods.

| Lever or composite delta | Gas vs earlier prototype | Derived USD (Ethereum p50 / p90 / Base p50 / Arbitrum p50) | Evidence / provenance |
|---|---:|---|---|
| Event `DC` | -680 | -0.000125016 / -0.001024231 / -0.000009564 / -0.000031593 | `historical-measurement` (prototype) |
| `via-IR` `DC` | -629 | -0.00011564 / -0.000947414 / -0.000008847 / -0.000029224 | `historical-measurement` (prototype) |
| Event `DC4` | -704 | -0.000129428 / -0.001060381 / -0.000009902 / -0.000032708 | `historical-measurement` ([§4.5](spec-part-01.md#45-cost-optimisations-considered)) |
| `via-IR` `DC4` | -596 | -0.000109573 / -0.000897709 / -0.000008383 / -0.00002769 | `historical-measurement` (prototype) |
| `(iii)` on `DC`: `6,800 - 1,309`, plus `ε` | 5,491 | 0.001009502 / 0.008270669 / 0.000077229 / 0.000255113 | `derived` ([§8.2](#82-cost-method-and-comparators) + prototype `DC`, composition `pending`) |
| `(iii)` on `DC4`: `6,800 - 1,300`, plus `ε` | 5,500 | 0.001011157 / 0.008284225 / 0.000077356 / 0.000255531 | `derived` ([§8.2](#82-cost-method-and-comparators) + prototype `DC4`, composition `pending`) |
| `(iii)` `WK`/`WW`: no saving demonstrated, plus `ε` | 6,800 | 0.001250157 / 0.010242314 / 0.00009564 / 0.00031593 | `derived` ([§8.2](#82-cost-method-and-comparators); `pending` on `WK`/`WW`) |

**Diagnostic execution-only margins for `DC` / `DC4` / `WK` / `WW`.** The baseline below is the historical prototype ETH-send margin `Safe - glaux` (NOT the current build), subtracting the forwarding delta: Ethereum `DC` `65,578 - 64,419`, `DC4` `65,578 - 65,239`, `WK` `84,680 - 71,552` (against Safe passkey), and `WW` `101,237 - 83,125` (against Safe passkey; 3-seat and 4-seat Safe passkey benchmarks remain `pending`, and `DC4` is compared conservatively against historical Safe 2-of-3 without claiming parity with Safe 2-of-4, which requires dedicated 4-seat measurement per [§4.4](spec-part-01.md#44-network-and-release-qualification)). On L2s, `DC4` models `DC + 820` gas (`32` non-zero bytes and frame difference) while keeping `DC`'s L1 data share constant (`X4` extra L1 calldata share `pending` measurement), so the `DC4` L2 row is an analytical scenario rather than a guaranteed lower bound. Base figures are gas equivalents `derived` from the prototype L1 share (not re-sampled historical fees), and Arbitrum conditionally holds L1 fees at zero. All other operations and matrix cells remain `pending` (ETH send does not prove full-matrix coverage). Post-upgrade margins shrink further by `ε` and current-design deltas ([§4.6](spec-part-01.md#46-derived-design-deltas)), excluded from the figures below.

Each cell reports `gas margin; USD` in the row's network (`Ethereum p50 / p90`; `Base p50`; `Arbitrum p50`). Negative margins indicate gas/USD above the historical Safe comparator (`derived` diagnostic execution-only scenarios, NOT verified `p50` total margins):

| Network / scenario | `DC` margin gas; USD | `DC4` margin gas; USD | `WK` margin gas; USD | `WW` margin gas; USD |
|---|---|---|---|---|
| ethereum / Un-upgraded, prototype baseline | 1,159; 0.000213078 / 0.001745712 | 339; 0.000062324 / 0.000510609 | 13,128; 0.002413539 / 0.019773691 | 18,112; 0.00332983 / 0.027280704 |
| ethereum / Minimal 1-slot model (4,700 gas) | -3,541; -0.000651001 / -0.005333534 | -4,361; -0.000801755 / -0.006568637 | 8,428; 0.001549459 / 0.012694444 | 13,412; 0.002465751 / 0.020201458 |
| ethereum / `(i)` non-viable ideal, no hash | -1,441; -0.000264923 / -0.002170467 | -2,261; -0.000415677 / -0.003405569 | 10,528; 0.001935537 / 0.015857512 | 15,512; 0.002851829 / 0.023364526 |
| ethereum / `(i)` with hash / altered layout | -3,541; -0.000651001 / -0.005333534 | -4,361; -0.000801755 / -0.006568637 | 8,428; 0.001549459 / 0.012694444 | 13,412; 0.002465751 / 0.020201458 |
| ethereum / `(ii)` full body, complete guards | -5,641; -0.001037079 / -0.008496602 | -6,461; -0.001187833 / -0.009731704 | 6,328; 0.001163382 / 0.009531377 | 11,312; 0.002079673 / 0.017038391 |
| ethereum / `(iii)` `(ii)` + event/`via-IR` | -4,332; -0.000796424 / -0.006524956 | -5,161; -0.000948833 / -0.007773615 | 6,328; 0.001163382 / 0.009531377 | 11,312; 0.002079673 / 0.017038391 |
| base / Un-upgraded, prototype baseline | 9,362; 0.000131674 | 8,542; 0.000120141 | 24,960; 0.000351056 | 33,639; 0.000473124 |
| base / Minimal 1-slot model (4,700 gas) | 4,662; 0.00006557 | 3,842; 0.000054037 | 20,260; 0.000284952 | 28,939; 0.00040702 |
| base / `(i)` non-viable ideal, no hash | 6,762; 0.000095106 | 5,942; 0.000083573 | 22,360; 0.000314488 | 31,039; 0.000436556 |
| base / `(i)` with hash / altered layout | 4,662; 0.00006557 | 3,842; 0.000054037 | 20,260; 0.000284952 | 28,939; 0.00040702 |
| base / `(ii)` full body, complete guards | 2,562; 0.000036034 | 1,742; 0.000024501 | 18,160; 0.000255416 | 26,839; 0.000377484 |
| base / `(iii)` `(ii)` + event/`via-IR` | 3,871; 0.000054445 | 3,042; 0.000042785 | 18,160; 0.000255416 | 26,839; 0.000377484 |
| arbitrum / Un-upgraded, prototype baseline | 9,430; 0.00043812 | 8,610; 0.000400023 | 24,992; 0.001161135 | 33,676; 0.001564596 |
| arbitrum / Minimal 1-slot model (4,700 gas) | 4,730; 0.000219757 | 3,910; 0.00018166 | 20,292; 0.000942772 | 28,976; 0.001346232 |
| arbitrum / `(i)` non-viable ideal, no hash | 6,830; 0.000317324 | 6,010; 0.000279226 | 22,392; 0.001040338 | 31,076; 0.001443799 |
| arbitrum / `(i)` with hash / altered layout | 4,730; 0.000219757 | 3,910; 0.00018166 | 20,292; 0.000942772 | 28,976; 0.001346232 |
| arbitrum / `(ii)` full body, complete guards | 2,630; 0.00012219 | 1,810; 0.000084093 | 18,192; 0.000845205 | 26,876; 0.001248666 |
| arbitrum / `(iii)` `(ii)` + event/`via-IR` | 3,939; 0.000183007 | 3,110; 0.000144491 | 18,192; 0.000845205 | 26,876; 0.001248666 |

**Additional prototype lever: EIP-2930 access list (`pending`, not adopted).** Prototype estimates for `A` showed `-200` gas for `glaux` and `-100` gas for Safe alongside `56` extra L1 calldata bytes, yielding only a `+100`-gas relative difference (not `+200` in extra margin). That estimate does not represent a measured upgraded path or a free read for `B`: while preserving threshold and authority, it alters the transaction envelope and MUST be tested for intrinsic list cost, access warmth, and L1 fees per network. This access-list option was considered and remains unadopted. If the prototype estimate transferred to all four pairs, scenario `(ii)` would gain `100` gas of relative margin before additional L1 data fees and checks. Actual costs and margins for all four pairs remain `pending`.

| Historical access-list hypothesis (not credited) | Gas | Derived USD (Ethereum p50 / p90 / Base p50 / Arbitrum p50) | Evidence |
|---|---:|---|---|
| Delta `glaux` `A` | -200 | -0.000036769 / -0.000301245 / -0.000002813 / -0.000009292 | `estimate` (prototype difference) |
| Delta Safe | -100 | -0.000018385 / -0.000150622 / -0.000001406 / -0.000004646 | `estimate` (prototype difference) |
| Relative margin delta (hypothetical for `DC`/`DC4`/`WK`/`WW`) | 100 | 0.000018385 / 0.000150622 / 0.000001406 / 0.000004646 | `estimate` (unmeasured) |

An earlier analytical optimised `DC` proxy was also evaluated: `52,292` gas on Ethereum (`59,092 + ε` with `6,800 + ε` dispatch; `derived` USD `0.009613709 / 0.078763394 / 0.000735473 / 0.0024295` and `0.010863866 / 0.089005708 / 0.000831114 / 0.00274543` in [§4.1](spec-part-01.md#41-measurement-method) order). That figure is NOT a compliant solution cost: it assumed compact calldata, `500` gas for hashing/memory, and a single non-zero word without proving feasibility, omitted required openings, guards, and invariants. The proxy was not extended to `DC4`, `WK`, `WW`, or annual profiles. The optimised annual profile was explicitly withdrawn. An upgrade cannot be funded by unproven savings or an address change; unmeasured levers belong in benchmark exploration, not in admitted figures, and [§5](spec-part-02.md#5-account-model)–[§7](#7-operations) remain unchanged.

### 8.4 Required design and cost model

**Required architecture: adopt `(ii)` (full replacement body), with allowed optimisations `(iii)` only when qualified.** Reject `(i)` in the current layout. The structural benefit is a single current module hop, NOT pre-proven cost. Every benchmark MUST transcribe and verify the following cost model for every operation `o`, network `r`, configuration, and state after `h` upgrades:

```text
C_upgraded(o, r, h) = C_reference(o, r) + D_dispatch(o, r) - S_body(o, r) + D_spec(o, r)
Delta_Safe(o, r, h) = (C_reference(o, r) - C_Safe_same_keys(o, r)) + D_dispatch(o, r) + D_spec(o, r) - S_body(o, r)
```

Here `C_Safe_same_keys(o, r)` is the same-key-count Safe technical comparator for that cell ([§4.2](spec-part-01.md#42-operation-cost-comparison)), `D_dispatch` includes all reads, hash checks, and forwarding, `S_body` is a **saving measured in the same benchmark** (never an automatic sum of historical prototype steps), and `D_spec` includes [§4.6](spec-part-01.md#46-derived-design-deltas). Total and worst-case gas MUST be measured regardless of sign. In execution gas, the dispatch estimate alone is `6,800 + ε` (USD in [§8.2](#82-cost-method-and-comparators)); total costs MUST use the full per-sample transaction formula rather than execution gas alone.

Against the historical prototype Ethereum ETH-send baseline, offsetting the `6,800`-gas dispatch overhead beyond the un-upgraded margin corresponds to derived execution-only differences from that comparator of `6,800 - 1,159 = 5,641` gas (`$0.001037079` p50 / `$0.008496602` p90 `derived`) for `DC` and `6,800 - 339 = 6,461` gas (`$0.001187833` p50 / `$0.009731704` p90 `derived`) for `DC4`, plus `ε` and specification deltas (NOT a pre-existing available saving). On Base and Arbitrum, scenario `(ii)` lies below the historical Safe baseline (`DC`: `+2,562` / `+2,630` gas; `DC4`: `+1,742` / `+1,810` gas, [§8.3](#83-alternatives-and-estimated-margins)) before `ε`, `X4`, and new L1 calldata shares (`pending`, with no margin guaranteed).

Annual usage profiles (`Σ weights × C_upgraded(o, r, h)`) MUST also be measured separately per year, network, and configuration—including birth, fourth-key addition, and expected key changes—and compared against the primary seed-phrase EOA annual profiles ([§4.4](spec-part-01.md#44-network-and-release-qualification)). Cost independence from `h` CANNOT be inferred from hop count alone: future modules can consume more gas within the single hop, so **every version** MUST repeat the full measurement and qualification suite.

**Evidence required for module-upgrade qualification (`pending`):** preservation of [§5](spec-part-02.md#5-account-model)–[§7](#7-operations), module security and differential parity, measured body savings and `ε` on the final execution format, activation and replacement costs, L1 data fees, the Safe passkey 2-of-4 matrix and missing signer pairs, and post-upgrade annual profiles. Every module upgrade MUST complete [§8.1](#81-upgrade-requirements) qualification before publication, including verification of `U1`–`U5` for releases classified as urgent.

### 8.5 First and subsequent upgrade costs

Every upgrade requires its own current authorization; no single PQ signature authorizes arbitrary future versions. An authorization is replayable across networks, not across different upgrades.

Given matching account, root, authority, and suitable local code, the same authorization is deliverable on every copy with `u < n`, even after `MIGRA` or `pqSetModule`. The client reads `UPGRADED` and `module()` at the same copy state: when `UPGRADED` is clear, `u` equals zero even if the PQ scheme has a positive epoch. A new or lagging copy can receive the latest applicable authorization directly without intermediate code or signatures for skipped versions, preceded in order by any certificates needed to reach the current authority.

A second signature over the same digest grants the same delivery window. If the bound authority changes (including via a leading certificate in `MIGRA`), the prior authorization is invalid under the new authority. For a still-current release, signers can re-sign for an undelivered epoch with the same target and hash and a new expiry; a superseded public authorization remains usable wherever `u < n` if its premises still hold, as accounts have no remote revocation.

For distinct targets with distinct `n`, once the higher `n` is delivered that target prevails regardless of delivery order. For equal `n`, the first accepted authorization prevails on each copy (copies may diverge until a higher common authorization is delivered). Before signing, the client records `(account, n, target, hash, validUntil, pqRoot)` in its journal; for each new release it assigns the smallest `n` strictly greater than every `n` previously signed in its journal or observed on chain copies (rejecting any higher `n`), never signs conflicting targets or hashes for the same `n`, and never assigns a higher `n` to superseded code as a rollback (though the core does not forbid codehash reuse). Every authorization MUST be preserved alongside birth and configuration artifacts.

**Declared jump limit:** The core imposes no bound on `n - u`. A single authorization with `n = 2^32 - 1` exhausts the upgrade channel on every copy that receives it: anyone holding it can deliver it before expiry wherever the other guards pass, and no subsequent version of `A`—not even an urgent security fix—can ever be installed on those copies (spending, `MIGRA`, and `pqSetModule` remain available under their own rules). Two targets signed at `n = 2^32 - 1` split copies permanently without remedy. Because the contract cannot distinguish client error from intentional signer choice, strict client enforcement of `n` assignment is mandatory.

Delivery is bundled with a necessary user operation: no mandatory extra transaction and no protocol subsidy or external sponsor are assumed. Local publication of verified code per network remains a precondition; **module-publication cost (`gas` and `USD`) is `pending` measurement**, with no subsidy or invented payer assumed.

The `~3,000,000`-gas PQ figure below is an order of magnitude borrowed from `MIGRA`, **NOT an upgrade execution frame** (first non-zero `SSTORE` vs subsequent overwrites, PQ verification, new events, and calldata MUST be re-measured). Both rows use the same order of magnitude for first and subsequent upgrades (no unmeasured `SSTORE` discount is assumed). Gas figures are `derived` / `pending` references for upgrade authorizations, and USD figures are `derived` execution-only components requiring L1 and overhead measurements:

| Authorization and stage | Unverified gas reference for upgrade | Derived USD: Ethereum p50 / p90 / Base p50 / Arbitrum p50 | Source and limit |
|---|---:|---|---|
| PQ, first | ~3,000,000 | 0.551539922 / 4.518667923 / 0.042194224 / 0.139380778 | `MIGRA` order of magnitude (`derived`, not an upgrade frame) |
| PQ, each subsequent | ~3,000,000 | 0.551539922 / 4.518667923 / 0.042194224 / 0.139380778 | Same `MIGRA` order of magnitude (subsequent writes `pending`) |

Bundling can share intrinsic gas and warm accesses, so full bundled gas and USD totals remain `pending`. On Ethereum, the PQ references (`$0.55` p50 / `$4.52` p90) already preclude any blanket "a few cents" claim, and on Base the L1 data share for PQ signatures is `pending` (so execution-only USD does not justify a sub-cent total claim).

`h` denotes upgrades *already applied*, not free upgrade authorizations. Annual usage profiles ([§4.4](spec-part-01.md#44-network-and-release-qualification)) use fixed activity weights excluding code upgrades, so a year with `q` code upgrades incurs `C_annual(h) + Σ incremental_update_cost(q)`. This maintenance cost MUST be published separately in gas and USD and included whenever upgrades occur in the measured profile (never hidden in per-spend overhead). Each additional positive-cost PQ authorization increases the annual maintenance total. The annual impact of frequent upgrades remains `pending` measurement. The single-current-module path remains mandatory for every `h`.

### 8.6 Qualification tests and evidence

All qualification checks below MUST be transcribed into executable test suites and verified prior to module qualification or release (status: `pending` execution on the final integrated build):

1. Cross-check first-upgrade `Q, H` copying (when `MODE_PQ` is set) and subsequent-upgrade preservation against null and non-null `MIGRA` and PQ-scheme install, replace, and remove (`pqSetModule`). Measure runtime/calldata bytes and cold/warm gas for first and subsequent upgrades (`n` adds `4 B` calldata on tag `0x00` only). Verify per frame that birth, spend, ERC-4337, ERC-1271, `MIGRA`, `pqSetModule`, dispatch, and `0x01` transport perform ONLY the `SLOAD`s and `SSTORE`s prescribed by [§5.5](spec-part-02.md#55-write-invariants), [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces), and [§8.1](#81-upgrade-requirements) item 4(a) (deriving `u` adds none, excluding standalone item-5 upgrade frames). Test jump (`n > u`), replay, conflicts, and `u = 2^32 - 1` exhaustion boundaries.
2. For PQ-scheme module `B`, verify upgrade-channel and storage-write invariants across all permitted orderings of `MIGRA`, install, replacement, and removal relative to first and subsequent `A` upgrades (including delivering identical `MIGRA` bytes to base and upgraded copies with `k = 0..4` and upgrade epoch `> 1`). Distinguish direct `B` frames from `A` dispatch in execution traces; repeat after replacing `A` and with `B == A`. Measure core bytes, cold/warm gas, first-upgrade copy, external calldata, and full cost on every qualified network.
3. As a spending-scheme module, `B` and its dependencies MUST have identical spend semantics on base and upgraded accounts. `B` MUST NOT call `module()`, read `MODULE_SLOT` or `MODULE_HASH_SLOT` via `SLOAD`, or inspect the `UPGRADED` bit (even indirectly); reading `STATE_SLOT` for `nonce` and `LOCK` MUST keep all other bits opaque. Reject separately any `B` reading `module()`, `MODULE_SLOT`/`MODULE_HASH_SLOT`, or `UPGRADED`, even when positive outputs match; non-conforming `B` does not qualify.
4. For every forwarded known selector, test `A` zero, codeless, wrong-codehash, and an EIP-7702 delegation designator whose own hash is stored: verify return bytes, length, padding, zero delegation, and zero prefund. With valid `A`, verify caller, anchoring, and lock admission before forwarding, both ERC-4337 callers, ERC-1271 callback under `LOCK`, and `SEL_PUBLISH` execution. On `0x01` transport, test `B` as a delegation designator with its own hash in `H` (`NoModule()`, zero delegation), and test `A` zero, codeless, wrong-codehash, and delegation designator with valid `B`: `B`'s spend MUST succeed with reads of `MODULE_SLOT` and `MODULE_HASH_SLOT` limited to the return snapshot and comparison.
5. For every upgrade, measure the full paths and verify the per-network and per-operation cost disclosure and comparator measurements required by [§8.1](#81-upgrade-requirements), item 1. Before publishing a release as urgent, verify the `U1` test on `M0` and on the release, the `U2` evidence, the `U3` diff, the `U4` optimisation record and measurements, and the prior dated `U5` decision. Verify the fee-optimisation entry in the public milestones for any measured increase attributable to the urgent fix.
6. Trace execution before and after first and subsequent upgrades: exactly one current module, zero calls to prior versions, call depth and `SLOAD` count independent of `h`; run static analysis of the dispatcher against loops, lists, or nesting, and verify by induction that upgrades replace the target rather than chaining modules.
7. Execute independent measurements for every release across all 10 signer pairs ([§4.2](spec-part-01.md#42-operation-cost-comparison)), `n = 3` and `n = 4`, all valid seat indices and reserves, worst-case calldata bytes, curve and passkey parity, native/ERC-4337/ERC-1271, deferred key changes, and comparison against same-`n` Safe and seed-phrase EOA, with dated gas and USD figures.
8. Measure Year 1 and Year 2 annual usage profiles separately across Ethereum, Base, Arbitrum, and every admitted network with `0x100`, before and after upgrades, recording incremental delivery costs and maintenance-included profiles without silent exclusions.
9. Verify PQ-only upgrade authorization with a full current root and two distinct SLH-DSA votes, both before and after MIGRA. Exercise zero and stale epochs, expiry, incorrect root, missing quorum, absent or mismatched code, EIP-7702 targets, invalid layout replies, and chain-independent delivery of the same authorization.
10. Perform write-set analysis per candidate module (`SSTORE`s reachable per selector and authority) against closed obligations `(a)`–`(g)` of [§8.1](#81-upgrade-requirements) item 4, including `(g)` on `isValidSignature`; verify `MIGRA` and `pqSpend` with `PqPair` succeed on the upgraded account; verify every curve-only or single-signature attempt to write the PQ anchor, fingerprints, or module slots fails; verify that for every selector the module returns to the core with entry `LOCK` unchanged ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces), [§8.1](#81-upgrade-requirements) item 4).
11. Run the full state-transition and invariant suite ([§11.3](spec-part-04.md#113-state-transitions)), differential parity against the independent Python oracle and between legacy and `via-IR` if enabled ([§11.4](spec-part-04.md#114-independent-oracle-and-parity)), reentrancy guards, and `expectedConfig`/`expectedUpdateNonce` invalidation between ERC-4337 validation and execution on an upgraded account. Every negative gas delta MUST be verified over the full transaction frame without altering target work, security, or single-confirmation user interaction.

### 8.7 Upgrade cost interpretation

```text
Before upgrade:       account (clone) -> implementation -> spend
After first upgrade:  account (clone) -> implementation -> current module -> spend
After later upgrades: account (clone) -> implementation -> new current module -> spend
```

Old modules leave the execution path completely: a hundred versions never become a hundred sequential hops. Every upgrade requires `PqPair` from the current reserve.

Using the `derived` execution-only references in [§8.5](#85-first-and-subsequent-upgrade-costs) (2026-11-04 pricing snapshot), a first PQ-authorized upgrade is estimated around `$0.55` on Ethereum (`p90` `$4.52`), `$0.042` on Base (`p90` `$0.045`), and `$0.139` on Arbitrum (`p90` `$0.140`), and each subsequent PQ-authorized upgrade has the same estimated order of magnitude and MUST be re-measured (upgrades are not free). These are execution-oriented references: L1 calldata bytes for PQ signatures, bundled delivery inside a spend, and module code publication all remain `pending` measurement.

After an upgrade, the two-slot forwarding overhead ([§8.2](#82-cost-method-and-comparators)) adds approximately `$0.00125` (`p90` `$0.01024`) on Ethereum, `$0.000096` (`p90` `$0.000102`) on Base, and `$0.000316` (`p90` `$0.000318`) on Arbitrum, plus guard checks (`ε`). A replacement module MUST account for this forwarding overhead and measure its full-path net cost against the Safe and seed-phrase EOA comparators before qualification. Every upgrade requires public disclosure of its measured USD delta per network and operation. An urgent security fix MUST satisfy all five criteria `U1`–`U5`; any measured increase attributable to it is tracked through fee optimisation in the public milestones. All figures above reflect the snapshot conditions in [§8.2](#82-cost-method-and-comparators) and [§8.5](#85-first-and-subsequent-upgrade-costs) and are not guaranteed quotes; every module upgrade requires full qualification under [§8.1](#81-upgrade-requirements) before publication, including measurements, independent review, and cost disclosure.

---

## 9 Device compatibility

No application-specific references appear in the contract or in this specification. The table below distinguishes **expected** support (derived from key-type interfaces in [§5.2](spec-part-02.md#52-key-types)) from **verified** compatibility (live-tested on actual devices and measured on the final integrated build).

| Example configuration | Expected key types | Expected PQ reserve | Historical prototype reference (covered pair only) | Verification status |
|---|---|---|---|---|
| Device with hardware `P-256` enclave + `secp256k1` key in keychain + passkey | 1, 3, 2 | Yes on devices signing `SLH-DSA` in software | `DC`: `0.982×` Safe L1 (`historical-measurement`); passkey pairs: `WK` | `(1,3)` prototype-measured only; `(1,2)` `pending` |
| Three distinct wallets (MetaMask, Ledger, Trezor) | 4, 4, 4 | Normally no (hardware without `SLH-DSA` today) | `EE`: `0.933×` Safe L1 (`historical-measurement` predating the readable `kind = 4` structs; re-measurement required) | Live EIP-712 `chainId`-less domain signing and field-level display of the readable `kind = 4` structs ([§5.7](spec-part-02.md#57-signature-domains)) `pending` verification |
| Software wallet with client-managed key | 3 | Yes if client generates `SLH-DSA` | `KK`: `0.914×` Safe L1 (`historical-measurement`) | `(3,3)` prototype-measured; final build `pending` |
| YubiKey only (FIDO2) | 2, 2, 2 | No (accepted by specification) | `WW`: `1.268×` Safe ECDSA L1, `0.840×` Safe passkey with matching WebAuthn count (`historical-measurement`) | `clientDataJSON` prefix on real hardware `pending` verification |
| YubiKey via PIV (raw `P-256` hash signing) | 1 | No | `DC` covers `(1,3)` only; `(1,1)` and `(1,2)` `pending` | `pending` live verification |
| Passkey in a password manager (Google, 1Password, Bitwarden, etc.) | 2 | No | `WK B`: `1.091×` Safe ECDSA L1, `0.845×` Safe passkey with matching WebAuthn count (`historical-measurement`) | `clientDataJSON` prefix on real managers `pending` verification |
| NFC tag or card signing raw `P-256` or `secp256k1` | 1 or 3 | No | `DC`/`KK` for `(1,3)`/`(3,3)` only; other pairs `pending` | `pending` live verification |
| Two hardware wallets + one passkey | 4, 4, 2 | No | `EE` covers `(4,4)` only; `(2,4)` `pending` (`WK` does not substitute for `(2,4)`) | Incomplete matrix (`pending`) |

**Compatibility rules:** Every combination of key types is permitted by the contract, including identical types across all seats. Post-quantum reserve availability depends on the chosen hardware: the client MUST require a reserve for every device capable of supporting `SLH-DSA`, whereas the contract does not certify hardware capability. `m = 0` or `m = 1` is permitted with explicitly disclosed reduced PQ protection; a device replacement can add reserve fingerprints conservatively while `m < 2` ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch), [§7.5](#75-device-replacement)).

Hardware capability entries in the table above represent **expected** support based on key-type interfaces and remain `pending` live verification on current devices and wallet firmware. On networks without precompile `0x100`, pairs using `P-256` cost `4–11×` Safe in the historical prototype measurements ([§4.4](spec-part-01.md#44-network-and-release-qualification)); all other pairs require dedicated measurement. No single example certifies an entire configuration: full qualification requires measuring the complete 10-pair matrix ([§4.2](spec-part-01.md#42-operation-cost-comparison)) across `n = 3` and `n = 4` and reporting full `glaux`/Safe/EOA gas and USD comparisons ([§4.4](spec-part-01.md#44-network-and-release-qualification)); missing combinations remain `pending`.
