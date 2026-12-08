# Building glaux

Run these commands from the root of a clean `bernalli/glaux` checkout. Use Bash for the CI setup steps and stop if a command fails.

## Prerequisites

- **Foundry `v1.7.1`** and **Python `3.12`**.
- **Solidity `0.8.28+commit.7893614a`** for `src/` and `script/`. Keep `viaIR` disabled for these sources under the project's compiler policy for [SOL-2026-7](https://blog.soliditylang.org/2026/10/22/yul-optimizer-knowledge-base-stale-bookkeeping-bug/).
- **Solidity `0.8.21+commit.d9974bed`** for the test verifier in `lib/p256-verifier`. The pinned verifier compilation unit uses `viaIR`.
- **Gitleaks `8.30.1`** and **OpenSSL `3.5` or later** (with `SLH-DSA-SHA2-128s` and `keccak-256` support) for the full CI Python test run.

Before building offline, install both compiler binaries where Foundry can find them. On Linux x86-64, CI verifies the SHA-256 of each binary and installs it at `$HOME/.svm/<version>/solc-<version>`. The workflow also shows how CI installs Gitleaks. See the [CI workflow](.github/workflows/ci.yml).

The checkout vendors the other Solidity dependencies under `lib/`. The source-only build requires `lib/account-abstraction` to be absent; CI then fetches it at a pinned commit for the full build and Solidity tests. See the [vendored dependency inventory](lib/VENDORED.md).

## Build and verify

The default configuration is `foundry.toml`. The Osaka configuration is selected per command with `FOUNDRY_CONFIG=foundry.osaka.toml`. Both compile the main contracts for `prague` with the optimizer enabled, `10000` runs, and `bytecode_hash = "none"`. The Osaka configuration runs tests under `osaka` execution rules. Use the default configuration without exporting Foundry overrides across the command blocks.

Check formatting, licences and the compiler pins before building. The checker validates both configurations, the approved verifier sources and import files, and the CI compiler pins. See the [compiler pin checker](.github/tools/check_compiler_pins.py).

```sh
forge fmt --check
python scripts/tools/check_licences.py
python .github/tools/check_public_licences.py
python -B .github/tools/check_compiler_pins.py
```

### Build the contracts only

Start in a checkout where `lib/account-abstraction` is absent. Run the cleanup from the repository root to remove previous build outputs and caches. Run each build's `src-only` check before proceeding.

```sh
test ! -e lib/account-abstraction
rm -rf -- out out-osaka cache/solidity-files-cache.json cache/osaka
FOUNDRY_TEST=src forge build src --offline --force --build-info
python -B .github/tools/check_build_info.py out --config foundry.toml --mode src-only
FOUNDRY_TEST=src FOUNDRY_CONFIG=foundry.osaka.toml forge build src --offline --force --build-info \
  --out out-osaka --cache-path cache/osaka
python -B .github/tools/check_build_info.py out-osaka --config foundry.osaka.toml --mode src-only
```

### Build the full tree

Run the workflow step named “Fetch and verify the Solidity test dependency” after both source-only checks pass. It fetches `lib/account-abstraction`, verifies the pinned commit and Git tree, and places the verified checkout under `lib/`. See the [CI workflow](.github/workflows/ci.yml).

From the repository root, clear the source-only build outputs and any previous code-hash views. Full verification checks the compiler inputs and binds the artifacts to the compiler outputs. It writes the verified artifacts into the two code-hash views, whose paths must be absent when each check starts. See the [build-info checker](.github/tools/check_build_info.py).

```sh
rm -rf -- out out-osaka cache/solidity-files-cache.json cache/osaka cache/codehash-default cache/codehash-osaka
forge build --offline --force --build-info
python -B .github/tools/check_build_info.py out --config foundry.toml --mode full --codehash-view cache/codehash-default
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --build-info \
  --out out-osaka --cache-path cache/osaka
python -B .github/tools/check_build_info.py out-osaka --config foundry.osaka.toml --mode full --codehash-view cache/codehash-osaka
```

Install the Python dependencies from the CI lockfile, then check both verified artifact sets against the code-hash lock and compare their bytecode.

```sh
python -m venv .venv
.venv/bin/python -m pip --isolated --disable-pip-version-check install \
  --index-url https://pypi.org/simple --require-hashes -r scripts/requirements.lock
.venv/bin/python scripts/tools/codehash_lock.py --check --out cache/codehash-default
.venv/bin/python scripts/tools/codehash_lock.py --check --out cache/codehash-osaka
.venv/bin/python scripts/tools/profile_bytecode_identity.py --a cache/codehash-default --b cache/codehash-osaka
.venv/bin/python .github/tools/check_checks_hash.py .github/tools/checks_hash_config.json --pre-canonical --manifest deploy/glaux-k1-testnet-candidate.json
```

## Run the tests

After both full builds pass verification, run the offline Solidity tests in this order.

```sh
forge test --offline \
  --no-match-path 'test/pqb-{migra,modlock,pqspend}/*' \
  --no-match-contract '^(ParityWrite|PqbPropsTest|PqbKitParityTest|PqbReaderTest|CorpusReplayTest)$' \
  --no-match-test '^(test_presentVectorPreservesDirectReadBytes|test_returnGuard_(precedesCopyInCore|traceWitnessOnModel)|test_gate_rejectsWrongListForSelectedBase|test_list_(parsesTheClosedList|rejectsUnknownCorpus)|testFuzz_step7_anySignatureBit_badAuth|test_S23_step7_oneFalseProofAmongFour_badAuth|test_V17_V19_step7_(wrongDomainOnSecondProof|wrongDomainSignatures)_badAuth|test_V19_step7_curveFamilyDigests_badAuth|test_step7_signatureBitFlip_everyRegion_badAuth|test_T9_secondNetwork_bornFromPublicDataOfTheFirst_m[34])\('
forge test --offline --match-path test/account/UpgradedDispatchMatrix.t.sol --match-test '^test_returnGuard_' -vvv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline \
  --out out-osaka --cache-path cache/osaka --code-size-limit 300000 \
  --no-match-path 'test/pqb-{migra,modlock,pqspend}/*' \
  --no-match-contract '^(ParityWrite|PqbPropsTest|PqbKitParityTest|PqbReaderTest|CorpusReplayTest|SpendWorldSequencesTest|SpendWorldStepsTest)$' \
  --no-match-test '^(test_presentVectorPreservesDirectReadBytes|test_returnGuard_(precedesCopyInCore|traceWitnessOnModel)|test_gate_rejectsWrongListForSelectedBase|test_list_(parsesTheClosedList|rejectsUnknownCorpus)|testFuzz_step7_anySignatureBit_badAuth|test_S23_step7_oneFalseProofAmongFour_badAuth|test_V17_V19_step7_(wrongDomainOnSecondProof|wrongDomainSignatures)_badAuth|test_V19_step7_curveFamilyDigests_badAuth|test_step7_signatureBitFlip_everyRegion_badAuth|test_T9_secondNetwork_bornFromPublicDataOfTheFirst_m[34]|testFuzz_worlds_body_(dynamic_offset_outside|missing_static_fields|wrong_uint8_width)|test_CONFIG_(3_badConfig_openingFieldMutated|(4_badEncoding_opOutOfDomainInitReserve|7_badEncoding_initReserveEveryIndexAboveZero)N[34])|test_F01_(op_(migra|pqCert_mode(Off|Pq)|pqModule|pqSpend)_truncationEveryByte|pq(Pair|Sig)_truncationEveryByte)_BadEncoding|test_F12_op_pqIndicesEveryNewPath_BadEncoding|test_F25_birthCurveProofs_truncationEveryByte_kind2MaximumN[34]_BadEncoding|test_SPEND_(1_badState_everyOpeningBitFlipWithZeroStateN4_F13|3_expired_validUntil(Past|Zero)WithEveryLaterCut_F01_F09_part[13]of3|4_(badEncoding_everyPrefixInsideOpening_F01|byReference_bitFlipEveryOpeningByte(After(Add|Replace)_F13|N3_F13|N4_F13_part[1-4]of4))|5_badEncoding_everyPrefixInsideSignatures_F01|6_badEncoding_valueLength33To255_F06_part[123]of3)|test_UPDSPEND_2_3_4_badEncoding_everyStrictPrefix_part2of2|test_initReserveSlh_(bindingTagOfTheDoubleFailsBadAuth|swapped(KeysAndSignatures|Signatures)FailBadAuth|swappedProofsFailBadEncoding)|test_traceOracle_(GC5_outOfDomainScalarTraceAccepted|PRE2_appliedTraceMatchesTheFullModel|PT09_firstKnownVectorCallRemoved|PT11_finalP256GroupRemoved|PT1[57]_spendCheckMovedFromTheAccountFrameTo[CR])|test_worlds_(apply_(leftoverRecorders_notInOutcome|step5_projection_revertsOracleProjectionMismatch|unmodelledWord_checkedForPresenceOnly)|birth_(curveKeys_bornInBothWorlds|journaledInEachWorld_replayRecreatesIt|probe_(oneWorldOnly|replayLosesBirth_revertsReplayMismatch|segmentDiffers_(bothBorn|rejectedInOne)))|failed_attempt_journaled|full_call_rollback|independent_external_state|journal_(deep_copy|records_sealed)|publish_(declaredSlot_oncePerWorld_replayRecreatesIt|fourSlotDomain_(badConfigIsJournaled|revertsDomainViolation))|restore_unlisted_sentinel|sender_origin_and_fault_replayed))\('
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline \
  --out out-osaka --cache-path cache/osaka --code-size-limit 300000 \
  --match-path test/account/UpgradedDispatchMatrix.t.sol --match-test '^test_returnGuard_' -vvv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline \
  --out out-osaka --cache-path cache/osaka \
  --match-path 'test/size/GlauxSize.t.sol'
```

- `ParityRead` runs in full (46 ops across all 75 committed parity vector files); `ParityWrite` (`test/parity/ParityWrite.t.sol`) is excluded because it writes Solidity execution outputs under `test/vectors/solidity_out/` for offline comparison against the oracle fixtures generated by `scripts/oracle/gen_vectors.py`. The `test/pqb-{migra,modlock,pqspend}/` suites, `PqbPropsTest`, `PqbReaderTest`, and `PqbMissingVectorTest.test_presentVectorPreservesDirectReadBytes` require generated PQB vectors (`PqbKitParityTest` also requires generated reader parity cases; smoke coverage runs in `pytest scripts/oracle/tests/test_pqb_vectors.py`). See the [PQB fixture instructions](test/pq/README.md).
- The [expected-reds list](test/tools/glaux_expected_reds.txt) records the PQB mutation baseline, the corpus replay suite, three `ReplayPropertiesTest` cases, and eight cases across `PqaPropsTest`, `PqaStep7Test`, and `PqaWorldsTest`. The remaining tests in those replay and PQA contracts still run.
- `ModLockOrderTraceTest` (once PQB vectors are prepared) and the two `UpgradedDispatchMatrixTest.test_returnGuard_*` cases require `-vvv`; see [PQB test instructions](test/pq/README.md#expected-failures). The ordinary run retains the dispatch matrix at its default verbosity.
- The Osaka test command raises the code-size limit for test harnesses. The [size tests](test/size/GlauxSize.t.sol) still assert the production bytecode limits explicitly. Osaka uses the native P-256 precompile at `0x100` (`hardfork = "osaka"`) and isolated top-level transactions (`isolate = true`), so scenarios requiring an empty `0x100` fallback trace (6 `UpdateSpendTraceOraclePropertyTest` cases), non-isolated sender nonces (`SpendWorldSequencesTest`, `SpendWorldStepsTest`, 4 `ReplayInitReserveSlhNegativesTest` cases, and 22 `World*` cases), or brute-force byte-truncation grammar loops exceeding `2^30` gas under `isolate = true` (33 cases) run under Prague and are excluded on the Osaka command; the software verifier tests run under both configurations.
- To run the isolated `100%` `src/` branch coverage gate enforced by CI, invoke `.venv/bin/python -B .github/tools/run_branch_coverage.py`.

Run the Python tests with the Python environment created above and the required Gitleaks version on your `PATH`. CI runs these tests; the optional lint below is not a CI step and uses the Ruff version pinned in `scripts/requirements.lock`.

```sh
test "$(gitleaks version)" = '8.30.1'
.venv/bin/python -m pytest scripts test/tools .github/tools -q -rs
.venv/bin/ruff check scripts
```

## Verify vendored copies offline

Use the dependency inventory to identify the upstream revision and any documented omissions. To verify offline, obtain the pinned upstream tree before disconnecting and use the documented recursive comparison against that local copy. The comparison runs offline once both trees are available. The compiler pin check above also checks the pinned P-256 source hashes offline. See [lib/VENDORED.md](lib/VENDORED.md).

See [README.md](README.md) for the project overview and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements.
