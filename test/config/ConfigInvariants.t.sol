// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {AccountSpec, Acct, CurveRef, CurveModel, CurveFixture} from "../spend/CurveFixture.sol";
import {
    ConfigHandler,
    SPEND_FAULTS,
    SPEND_FAULT_EXPIRED_ZERO,
    SPEND_FAULT_COMMITMENT,
    SPEND_FAULT_TRAILING,
    SPEND_FAULT_FOREIGN_SIGNER,
    CONFIG_FAULTS,
    CONFIG_FAULT_OLD_SALT,
    CONFIG_FAULT_INDEX,
    CONFIG_FAULT_DUPLICATE,
    CONFIG_FAULT_FOREIGN_SIGNER,
    CONFIG_FAULT_TRAILING,
    OTHER_PATHS,
    CALL_SHAPES,
    SHAPE_TOKEN,
    CONFIG_TOKEN,
    CONFIG_SPENDER,
    IConfigToken,
    OP_SEED_REPLACE,
    OP_SEED_ADD,
    OP_SEED_REMOVE,
    KEY_MODE_FRESH,
    KEY_MODE_TWIN,
    KEY_MODE_COPY,
    KEY_MODE_BITS,
    RESERVE_FAULTS,
    PUBLISHED_SLOT,
    PUBLISH_KEY_BIT,
    PUBLISH_NONCE_SHIFT,
    PUBLISH_OPENING_CURRENT,
    PUBLISH_OPENING_STALE,
    PUBLISHER_HANDLER,
    PUBLISHER_ACCOUNT,
    PUBLISHERS
} from "./ConfigHandler.sol";
import {ReserveRef, BindingSlhVerifierDouble} from "./InitReserveFixture.sol";
import {
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    LOCK,
    ANCHORED,
    ROTATED
} from "../../src/lib/GlauxConstants.sol";

// INIT_RESERVE (op 4) runs as two handler actions (valid, and with one field mutated) with the binding SLH verifier
// double at SLH_VERIFIER (InitReserveFixture.sol): a declared test double that accepts only the binding tag, so it
// checks the order of the checks and the binding of each proof, not possession and not PQ security. The account is
// injected; the journaled birth on two worlds is in ConfigTransitions.t.sol (S-08) and the birth itself in
// test/worlds.

/// @notice Stateful invariants of the curve paths on one injected ANCHORED | ROTATED account: random sequences of
/// valid and invalid spends, REPLACE, ADD, REMOVE and INIT_RESERVE blocks and of the entries that are neither,
/// against a test-side model of the state word and the PQ root.
/// - I-02: the nonce grows only on an applied spend, the updateNonce only on an applied block; other paths keep both.
/// - I-04: only an applied INIT_RESERVE changes PQ_ROOT_SLOT, to root(epoch + 1, W) with every fingerprint of V kept
///   and at least one added; spends, REPLACE, ADD, REMOVE, rejections and the other paths keep it.
/// - I-05: LOCK is off at the end of every transaction.
/// - I-07: spend, REPLACE, ADD and REMOVE write only STATE_SLOT, INIT_RESERVE only STATE_SLOT and PQ_ROOT_SLOT, an
///   applied publishConfig only PUBLISHED_SLOT; rejections and the other paths write nothing.
/// - I-11 (LIJ-03): PUBLISHED_SLOT is 0 before the first surviving publication, otherwise the key of the last one, also
///   after later configuration changes; publishConfig emits at most one Configured per pair (updateNonce, pqEpoch);
///   every action other than publishConfig leaves PUBLISHED_SLOT unchanged, read before and after the action.
/// - §11.3 Discover count parity: the account's surviving Discover logs are exactly one per applied REPLACE or ADD
///   block (no birth term: the account is injected), in order, each with topic 1 the slot hash its block installed.
/// - C.4, G-SEQ: the account holds tokens and an allowance on the ERC-20 fixture; valid spends approve and transfer,
///   rejected spends carry the same calls, and after every rejection token balances, allowance and ETH are as before.
/// @dev The handler checks every action by itself (exact revert data, effects, storage diff, logs) and reverts on a
/// divergence, so the invariant campaigns run with fail-on-revert. The deterministic sweeps call the same actions to
/// cover the whole domain on every run: every signing pair, every kind at every slot, n = 3 and n = 4, every fault
/// of the handler, both callvalue cases. Three concrete accounts vary n, the kinds, the counters and the PQ root
/// (two fingerprints, none, one).
abstract contract ConfigInvariantsBase is CurveFixture {
    uint256 internal constant ACCOUNT_BALANCE = 10 ether;
    uint256 internal constant HANDLER_BALANCE = 1_000 ether;
    uint256 internal constant ACTIONS = 10;
    /// @dev Actions of the seeded sequence: all but the counter harness, which would pin the counters early.
    uint256 internal constant SEQUENCE_ACTIONS = 8;
    /// @dev Actions of the seeded publication sequence: publishConfig, the spends, the blocks and the bundle, with
    /// their rejections (otherPath and the counter harness are not drawn).
    uint256 internal constant PUBLISH_SEQUENCE_ACTIONS = 8;
    /// @dev Bits of a publication key above bit 48 (spec §5.4: bits [49, 256) are 0).
    uint256 internal constant PUBLISH_HIGH_SHIFT = 49;
    uint256 internal constant UPDATE_NONCE_BITS = 0xffff;
    uint256 internal constant PQ_EPOCH_BITS = 0xffffffff;
    /// @dev SEL_UPDATE_SPEND bundles of the deterministic sweep.
    uint256 internal constant UPDATE_SPEND_SWEEP = 12;
    /// @dev INIT_RESERVE attempts of the one-by-one sweep: from at most two fingerprints, two can apply.
    uint256 internal constant RESERVE_ATTEMPTS = 3;
    uint256 internal constant SEQUENCE_STEPS = 48;
    uint256 internal constant KINDS = 4;
    string internal constant TOKEN_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    uint256 internal constant TOKEN_FUNDS = 1_000_000 ether;
    uint256 internal constant TOKEN_ALLOWANCE = 5 ether;

    ConfigHandler internal handler;
    address internal glauxAccount;
    uint256 internal initialState;
    bytes32 internal initialPqRoot;
    uint256 internal initialFingerprints;

    /// @dev The account of the concrete test.
    function _spec() internal pure virtual returns (AccountSpec memory);

    function setUp() public override {
        super.setUp();
        // A call to an empty P-256 address can mask a later empty revert in the same test transaction. Where 0x100
        // is a native precompile forge refuses the etch, and the native answer already avoids the rewrite.
        (bool etched,) =
            address(vm).call(abi.encodeWithSignature("etch(address,bytes)", address(0x100), P256_SOFT.code));
        if (etched) assertEq(keccak256(address(0x100).code), keccak256(P256_SOFT.code), "fixture: 0x100 not etched");
        AccountSpec memory s = _spec();
        Acct memory a = _createAccount(s);
        glauxAccount = a.addr;
        vm.deal(glauxAccount, ACCOUNT_BALANCE);
        deployCodeTo(TOKEN_ARTIFACT, CONFIG_TOKEN);
        IConfigToken(CONFIG_TOKEN).fixtureSetBalance(glauxAccount, TOKEN_FUNDS);
        IConfigToken(CONFIG_TOKEN).fixtureSetAllowance(glauxAccount, CONFIG_SPENDER, TOKEN_ALLOWANCE);
        initialState = _state(glauxAccount);
        initialPqRoot = _pqRootStored(glauxAccount);
        initialFingerprints = ReserveRef.nonzeroCount(s.keyIds);
        // The binding verifier double of the op 4 proofs (InitReserveFixture.sol), before the handler checks it.
        vm.etch(SLH_VERIFIER, address(new BindingSlhVerifierDouble()).code);
        handler = new ConfigHandler(glauxAccount, s);
        vm.deal(address(handler), HANDLER_BALANCE);
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: _actions()}));
    }

    function _actions() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](ACTIONS);
        s[0] = ConfigHandler.spend.selector;
        s[1] = ConfigHandler.spendRejected.selector;
        s[2] = ConfigHandler.change.selector;
        s[3] = ConfigHandler.changeRejected.selector;
        s[4] = ConfigHandler.otherPath.selector;
        s[5] = ConfigHandler.initReserve.selector;
        s[6] = ConfigHandler.initReserveRejected.selector;
        s[7] = ConfigHandler.updateAndSpend.selector;
        s[8] = ConfigHandler.counterNearLimit.selector;
        s[9] = ConfigHandler.publishConfig.selector;
    }

    /// @dev The checks of the invariant functions, also run after every step of the seeded sequence.
    function _assertAccountFollowsModel() internal view {
        uint256 st = _state(glauxAccount);
        assertEq(st, handler.expectedState(), "I-02: state word differs from the model");
        assertEq(
            uint256(CurveRef.nonceOf(st)),
            handler.nonceBase() + handler.spendsApplied(),
            "I-02: nonce differs from base + applied spends"
        );
        assertEq(
            uint256(CurveRef.updateNonceOf(st)),
            handler.updateNonceBase() + handler.changesApplied(),
            "I-02: updateNonce differs from base + applied blocks"
        );
        assertEq(_pqRootStored(glauxAccount), handler.expectedPqRoot(), "I-04: PQ_ROOT_SLOT differs from the model");
        if (handler.reservesApplied() == 0) {
            assertEq(_pqRootStored(glauxAccount), initialPqRoot, "I-04: PQ_ROOT_SLOT changed without INIT_RESERVE");
        }
        assertEq(st & LOCK, 0, "I-05: LOCK is on between transactions");
        assertEq(CurveRef.flagsOf(st), ANCHORED | ROTATED, "I-05: a flag other than ANCHORED and ROTATED is on");
        assertEq(vm.load(glauxAccount, bytes32(MODULE_SLOT)), bytes32(0), "I-07: MODULE_SLOT written");
        assertEq(vm.load(glauxAccount, bytes32(MODULE_HASH_SLOT)), bytes32(0), "I-07: MODULE_HASH_SLOT written");
        assertEq(glauxAccount.balance, handler.expectedBalance(), "account balance differs from the value accounting");
        _assertPublication();
        _assertDiscoverParity();
    }

    /// @dev §11.3 `Discover` count parity on the surviving history of the account. The account emitted n Discover logs
    /// at birth plus one per surviving REPLACE or ADD block. Here n is 0, because the account is injected and its birth
    /// lies outside the run. Log i carries in topic 1 the slot hash that the i-th of those blocks installed, and no
    /// other path (spends, INIT_RESERVE, REMOVE, publishConfig, receptions, hooks, unknown selectors, rejections)
    /// adds a Discover.
    function _assertDiscoverParity() internal view {
        uint256 installed = handler.survivingReplaceAndAdd();
        assertEq(handler.expectedDiscoverCount(), installed, "spec 11.3: one installed slot hash per REPLACE or ADD");
        uint256 count = handler.recordedDiscoverCount();
        assertEq(count, installed, "spec 11.3: Discover count differs from the surviving REPLACE and ADD blocks");
        for (uint256 i = 0; i < count; i++) {
            assertEq(
                handler.recordedDiscoverTopicAt(i),
                handler.expectedDiscoverTopicAt(i),
                "spec 11.3: Discover topic 1 differs from the slot hash its block installed"
            );
        }
    }

    /// @dev I-11 against the ghost set of the handler. PUBLISHED_SLOT is 0 while no publication applied, otherwise the
    /// key of the last applied one, whatever configuration changes came after it. Every published pair has exactly
    /// one Configured from publishConfig. Keys are publishKey words (bit 48 set, bits [49, 256) zero) and strictly
    /// grow in publication order: neither counter of the pair decreases (spec §5.4), so no pair comes back.
    function _assertPublication() internal view {
        uint256 word = uint256(vm.load(glauxAccount, bytes32(PUBLISHED_SLOT)));
        assertEq(word, handler.expectedPublished(), "I-11: PUBLISHED_SLOT differs from the model");
        uint256 count = handler.publishedKeyCount();
        assertEq(count, handler.publishesApplied(), "I-11: one key per applied publication");
        if (count == 0) {
            assertEq(word, 0, "I-11: PUBLISHED_SLOT is not zero before the first publication");
            return;
        }
        assertEq(word, handler.publishedKeyAt(count - 1), "I-11: PUBLISHED_SLOT is not the key of the last publication");
        uint256 previous;
        for (uint256 i = 0; i < count; i++) {
            uint256 key = handler.publishedKeyAt(i);
            assertTrue(handler.pairPublished(key), "I-11: a published key is missing from the set");
            assertEq(
                handler.configuredPerKey(key), 1, "I-11: publishConfig emitted other than one Configured for a pair"
            );
            assertEq(key >> PUBLISH_HIGH_SHIFT, 0, "spec 5.4: a key has a bit above bit 48");
            assertTrue((key & PUBLISH_KEY_BIT) != 0, "spec 5.4: a key without bit 48");
            if (i > 0) assertGt(key, previous, "spec 5.4: a later publication has a pair not after the earlier one");
            previous = key;
        }
    }

    /// @dev publishKey of spec §5.4 for an updateNonce and a pqEpoch.
    function _key(uint256 updateNonce, uint256 epoch) internal pure returns (uint256) {
        return PUBLISH_KEY_BIT | (updateNonce << PUBLISH_NONCE_SHIFT) | epoch;
    }

    function _published() internal view returns (uint256) {
        return uint256(vm.load(glauxAccount, bytes32(PUBLISHED_SLOT)));
    }

    function _pairCount() internal view returns (uint256) {
        return handler.n() == 4 ? 6 : 3;
    }

    /// @dev A handler seed with `seed % count == choice` and `seed >> 8 == count * extra` (choice < 256).
    function _faultSeed(uint256 choice, uint256 count, uint256 extra) internal pure returns (uint256) {
        return choice + count * (extra << 8);
    }

    function _keySeed(uint256 mode, uint256 rest) internal pure returns (uint256) {
        return mode | (rest << KEY_MODE_BITS);
    }

    // =============================================================================================== spend sweeps

    // I-02, I-04, I-05, I-07
    /// @notice Every signing pair of the account, callvalue 0 and > 0: each spend applies, moves the nonce by one and
    /// writes only STATE_SLOT.
    function test_I02_I04_I05_I07_spendEveryPairBothCallvalues() public {
        uint256 pairs = _pairCount();
        for (uint256 p = 0; p < pairs; p++) {
            for (uint256 v = 0; v < 2; v++) {
                handler.spend(p, p * 2 + v, v);
            }
        }
        assertEq(handler.spendsApplied(), pairs * 2, "every spend of the sweep applies");
        assertEq(handler.spendsRejected(), 0, "no spend of the sweep is rejected");
        assertEq(_updateNonce(glauxAccount), CurveRef.updateNonceOf(initialState), "I-02: spends kept the updateNonce");
        _assertAccountFollowsModel();
    }

    // I-02, I-05, I-07
    /// @notice Every call batch (none, transfer, probe that reads the state word, ETH and a hook to the account itself
    /// while LOCK is on, data, mixed, token approve and transfer), callvalue 0 and > 0: LOCK is on during the calls
    /// and off after them; the token batch moves exactly its tokens and allowance.
    function test_I02_I05_I07_spendEveryCallShapeBothCallvalues() public {
        for (uint256 s = 0; s < CALL_SHAPES; s++) {
            for (uint256 v = 0; v < 2; v++) {
                handler.spend(s + v, s, v);
            }
        }
        assertEq(handler.spendsApplied(), CALL_SHAPES * 2, "every spend of the sweep applies");
        assertEq(handler.probe().observations(), 4, "the two observing batches ran twice each");
        assertEq(handler.tokenSpendsApplied(), 2, "the token batch ran twice");
        assertLt(IConfigToken(CONFIG_TOKEN).balanceOf(glauxAccount), TOKEN_FUNDS, "C.4: the token batch moved no token");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice Every spend fault of the handler (SPEND steps 3, 4, 6, 9 and 10), callvalue 0 and > 0: each is
    /// rejected with its exact error, and nothing changes, token balances and allowance included. A token spend runs
    /// first, so that the comparisons start from moved token state.
    function test_I02_I04_I05_I07_spendRejectionsEveryFaultBothCallvalues() public {
        handler.spend(0, SHAPE_TOKEN, 1);
        assertEq(handler.tokenSpendsApplied(), 1, "G-SEQ: the token spend applied");
        uint256 afterTokenSpend = _state(glauxAccount);
        for (uint256 fault = 0; fault < SPEND_FAULTS; fault++) {
            for (uint256 v = 0; v < 2; v++) {
                handler.spendRejected(fault + v, _faultSeed(fault, SPEND_FAULTS, fault * 7 + v), v);
            }
            assertEq(handler.spendFaultHits(fault), 2, "every fault ran twice");
        }
        assertEq(handler.spendsApplied(), 1, "only the token spend applies, no faulty one");
        assertEq(handler.spendsRejected(), SPEND_FAULTS * 2, "every faulty spend is rejected");
        assertGt(handler.rejectedTokenBatches(), 0, "C.4: no rejected spend carried the token batch");
        assertEq(_state(glauxAccount), afterTokenSpend, "I-02: rejected spends left the state word unchanged");
        _assertAccountFollowsModel();
    }

    // ============================================================================================== config sweeps

    // I-02, I-04, I-05, I-07
    /// @notice REPLACE of every slot with a fresh key of every kind, signing pairs rotating, callvalue 0 and > 0.
    function test_I02_I04_I05_I07_replaceEverySlotWithEveryKind() public {
        uint8 n0 = handler.n();
        for (uint256 j = 0; j < n0; j++) {
            for (uint256 kind = 1; kind <= KINDS; kind++) {
                handler.change(OP_SEED_REPLACE, j + kind, j, _keySeed(KEY_MODE_FRESH, kind - 1), kind % 2);
            }
        }
        assertEq(handler.changesApplied(), uint256(n0) * KINDS, "every REPLACE of the sweep applies");
        assertEq(handler.survivingReplaceAndAdd(), uint256(n0) * KINDS, "spec 11.3: one Discover per REPLACE");
        assertEq(handler.n(), n0, "REPLACE keeps n");
        assertEq(_nonce(glauxAccount), CurveRef.nonceOf(initialState), "I-02: blocks kept the nonce");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice ADD and REMOVE of slot 3 in turn, the added key of every kind, every signing pair of n = 3 and n = 4,
    /// callvalue 0 and > 0.
    function test_I02_I04_I05_I07_addAndRemoveEveryKindEveryPair() public {
        uint8 n0 = handler.n();
        uint256 rounds = 6;
        for (uint256 i = 0; i < rounds; i++) {
            uint256 keySeed = _keySeed(KEY_MODE_FRESH, i % KINDS);
            if (n0 == 3) {
                handler.change(OP_SEED_ADD, i, 3, keySeed, i % 2);
                assertEq(handler.n(), 4, "ADD takes n to 4");
                handler.change(OP_SEED_REMOVE, i, 3, 0, (i + 1) % 2);
                assertEq(handler.n(), 3, "REMOVE takes n back to 3");
            } else {
                handler.change(OP_SEED_REMOVE, i, 3, 0, i % 2);
                assertEq(handler.n(), 3, "REMOVE takes n to 3");
                handler.change(OP_SEED_ADD, i, 3, keySeed, (i + 1) % 2);
                assertEq(handler.n(), 4, "ADD takes n back to 4");
            }
        }
        assertEq(handler.changesApplied(), rounds * 2, "every ADD and REMOVE of the sweep applies");
        assertEq(handler.survivingReplaceAndAdd(), rounds, "spec 11.3: one Discover per ADD, none per REMOVE");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice ADD on n = 4 and REMOVE on n = 3 are rejected at CONFIG step 7 (BadEncoding: X and root match, so
    /// steps 5-6 pass), and n never leaves {3, 4}.
    function test_I02_I04_I05_I07_addOnFourAndRemoveOnThreeRejected() public {
        if (handler.n() == 3) {
            handler.change(OP_SEED_REMOVE, 0, 3, 0, 1);
            assertEq(handler.lastRevert(), errBadEncoding(), "step 7: REMOVE with n = 3");
            handler.change(OP_SEED_ADD, 0, 3, _keySeed(KEY_MODE_FRESH, 0), 0);
        }
        assertEq(handler.n(), 4, "the account has four slots");
        handler.change(OP_SEED_ADD, 1, 3, _keySeed(KEY_MODE_FRESH, 1), 1);
        assertEq(handler.lastRevert(), errBadEncoding(), "step 7: ADD with n = 4");
        assertEq(handler.n(), 4, "no path takes n to 5");
        handler.change(OP_SEED_REMOVE, 2, 3, 0, 0);
        assertEq(handler.n(), 3, "REMOVE takes n to 3");
        handler.change(OP_SEED_REMOVE, 0, 3, 0, 1);
        assertEq(handler.lastRevert(), errBadEncoding(), "step 7: REMOVE with n = 3");
        assertEq(handler.n(), 3, "no path takes n to 2");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice An attempted twin or exact copy of another slot is rejected. The original pair still spends.
    function test_I02_I04_I05_I07_twinSelfAndCopyKeys() public {
        handler.change(OP_SEED_REPLACE, 0, 1, _keySeed(KEY_MODE_TWIN, 0), 0);
        assertEq(handler.lastRevert(), errDuplicate(), "CONFIG step 9: twin of another slot");
        assertEq(handler.changesApplied(), 0, "no twin installed");
        handler.spend(0, 0, 1);
        assertEq(handler.spendsApplied(), 1, "the original pair spends");

        handler.change(OP_SEED_REPLACE, 1, 2, _keySeed(KEY_MODE_COPY, 2), 0);
        assertEq(handler.changesApplied(), 1, "a slot may be replaced by its own key");
        handler.change(OP_SEED_REPLACE, 1, 2, _keySeed(KEY_MODE_COPY, 0), 1);
        assertEq(handler.lastRevert(), errDuplicate(), "CONFIG step 9: copy of another slot");
        handler.change(OP_SEED_REPLACE, 1, 1, _keySeed(KEY_MODE_FRESH, 3), 0);
        handler.spend(0, 0, 0);
        assertEq(handler.changesApplied(), 2, "applied blocks");
        assertEq(handler.changesRejected(), 2, "rejected blocks");
        assertEq(handler.spendsApplied(), 2, "applied spends");
        assertEq(handler.spendsRejected(), 0, "rejected spends");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice Every config fault of the handler (CONFIG steps 3, 4, 5, 7, 9, 11, 12 and 13) on REPLACE and on the
    /// ADD or REMOVE that fits n, callvalue 0 and > 0: exact error, and nothing changes.
    function test_I02_I04_I05_I07_changeRejectionsEveryFaultBothOpsBothCallvalues() public {
        for (uint256 fault = 0; fault < CONFIG_FAULTS; fault++) {
            for (uint256 opChoice = 0; opChoice < 2; opChoice++) {
                for (uint256 v = 0; v < 2; v++) {
                    uint256 seed = fault * 5 + opChoice * 2 + v;
                    handler.changeRejected(
                        opChoice, fault + v, fault + opChoice + (seed << 8), _faultSeed(fault, CONFIG_FAULTS, seed), v
                    );
                }
            }
            assertEq(handler.configFaultHits(fault), 4, "every fault ran four times");
        }
        assertEq(handler.changesApplied(), 0, "no faulty block applies");
        assertEq(handler.changesRejected(), CONFIG_FAULTS * 4, "every faulty block is rejected");
        assertEq(_state(glauxAccount), initialState, "I-02: rejected blocks left the state word unchanged");
        _assertAccountFollowsModel();
    }

    // ============================================================================================ reserve sweeps

    // I-02, I-04, I-05, I-07
    /// @notice INIT_RESERVE adding one fingerprint per block (the lowest free position), callvalue 0 and > 0: from m
    /// fingerprints, 2 - m blocks apply (CONFIG step 14: PQ_ROOT_SLOT, PqChanged then KeyChanged, add-only) and the
    /// next ones are rejected at step 8d (BadConfig: V already holds two). A spend and a REPLACE then apply over the
    /// new root and keep it.
    function test_I02_I04_I05_I07_initReserveOneByOneUntilTwoFingerprints() public {
        uint256 applies = initialFingerprints < 2 ? 2 - initialFingerprints : 0;
        for (uint256 i = 0; i < RESERVE_ATTEMPTS; i++) {
            handler.initReserve(i, 0, i % 2);
            if (i < applies) {
                assertEq(handler.reservesApplied(), i + 1, "step 14: the block applies");
            } else {
                assertEq(handler.lastRevert(), errBadConfig(), "step 8d: V already holds two fingerprints");
            }
        }
        assertEq(handler.reservesApplied(), applies, "applied INIT_RESERVE blocks");
        assertEq(handler.reservesRejected(), RESERVE_ATTEMPTS - applies, "rejected INIT_RESERVE blocks");
        assertEq(handler.expectedPqRoot() == initialPqRoot, applies == 0, "I-04: the root moved iff a block applied");
        bytes32 root = handler.expectedPqRoot();
        handler.spend(0, 0, 1);
        handler.change(OP_SEED_REPLACE, 1, 0, _keySeed(KEY_MODE_FRESH, 2), 0);
        assertEq(handler.spendsApplied(), 1, "a spend applies over the new root");
        assertEq(handler.changesApplied(), applies + 1, "a REPLACE applies over the new root");
        assertEq(_pqRootStored(glauxAccount), root, "I-04: a curve operation moved the new root");
        _assertAccountFollowsModel();
    }

    // I-02, I-04, I-05, I-07
    /// @notice Every INIT_RESERVE fault of the handler (CONFIG steps 8a or 8c, 8e, 8f, 10b, 11, 12b and 13; 8d first
    /// when V already holds two fingerprints), callvalue 0 and > 0: exact error, and nothing changes, PQ root included.
    function test_I02_I04_I05_I07_initReserveRejectionsEveryFaultBothCallvalues() public {
        for (uint256 fault = 0; fault < RESERVE_FAULTS; fault++) {
            for (uint256 v = 0; v < 2; v++) {
                uint256 seed = fault * 3 + v;
                handler.initReserveRejected(fault + v, _faultSeed(fault, RESERVE_FAULTS, seed), v);
            }
            assertEq(handler.reserveFaultHits(fault), 2, "every fault ran twice");
        }
        assertEq(handler.reservesApplied(), 0, "no faulty INIT_RESERVE applies");
        assertEq(handler.reservesRejected(), RESERVE_FAULTS * 2, "every faulty INIT_RESERVE is rejected");
        assertEq(_state(glauxAccount), initialState, "I-02: rejected blocks left the state word unchanged");
        assertEq(_pqRootStored(glauxAccount), initialPqRoot, "I-04: rejected blocks left the PQ root unchanged");
        _assertAccountFollowsModel();
    }

    // ========================================================================================= update and spend

    // I-02, I-04, I-05, I-07
    /// @notice SEL_UPDATE_SPEND with 1, 2 and 3 blocks, callvalue 0 and > 0. Even rounds start with block seed 0 mod 3
    /// (INIT_RESERVE while the vector holds fewer than two fingerprints), odd rounds with 1 mod 3 (the ADD or REMOVE
    /// that fits n). After each bundle the account follows the model: nonce + 1 and updateNonce + k when it applies,
    /// PQ_ROOT_SLOT moved only by its INIT_RESERVE blocks, LOCK off, flags ANCHORED | ROTATED.
    function test_I02_I04_I05_I07_updateAndSpendOneToThreeBlocks() public {
        uint256 expectedBlocks;
        for (uint256 i = 0; i < UPDATE_SPEND_SWEEP; i++) {
            uint256 draw = uint256(keccak256(abi.encode("glaux.test.config-invariants.bundle", i))) >> 8;
            uint256 blockSeed = 3 * draw + (i % 2);
            uint256 pairSeed = i == 2 ? type(uint256).max : i * 7;
            handler.updateAndSpend((3 * i << 8) + i, blockSeed, pairSeed, i % 2);
            expectedBlocks += 1 + i % 3;
            assertEq(handler.updateSpendBlocksApplied(), expectedBlocks, "wrong number of applied blocks");
            _assertAccountFollowsModel();
        }
        assertEq(
            handler.updateSpendsApplied() + handler.updateSpendsRejected(), UPDATE_SPEND_SWEEP, "every bundle ran once"
        );
        assertEq(handler.updateSpendsApplied(), UPDATE_SPEND_SWEEP, "every bundle of the sweep applies");
        if (initialFingerprints < 2) {
            assertGt(handler.reservesApplied(), 0, "an INIT_RESERVE block applied in a bundle");
        }
        assertEq(handler.spendsApplied(), UPDATE_SPEND_SWEEP, "each bundle applied its spend");
    }

    // ================================================================================================ other paths

    // I-02, I-05, I-07
    /// @notice Receive, the three receiver hooks, tokensReceived, an unknown selector and 1-3 byte calldata, callvalue
    /// 0 and > 0: none moves a counter or writes storage. tokensReceived with value and the unknown entries without
    /// value are rejected (empty data, NoModule). The sweep runs twice: before any publication and again after one, so
    /// that every path is also checked with PUBLISHED_SLOT holding a key.
    function test_I02_I05_I07_otherPathsKeepCountersAndStorage() public {
        assertEq(_published(), 0, "I-11: unpublished before the first sweep");
        for (uint256 phase = 0; phase < 2; phase++) {
            if (phase == 1) {
                handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_HANDLER, 0);
                assertEq(handler.publishesApplied(), 1, "publication before the second sweep");
                assertGt(_published(), 0, "I-11: published before the second sweep");
            }
            for (uint256 p = 0; p < OTHER_PATHS; p++) {
                for (uint256 v = 0; v < 2; v++) {
                    handler.otherPath(_faultSeed(p, OTHER_PATHS, v), v);
                }
            }
            _assertAccountFollowsModel();
        }
        assertEq(handler.othersAccepted() + handler.othersRejected(), OTHER_PATHS * 4, "each path ran in both phases");
        assertEq(handler.othersRejected(), 10, "five rejected calls in each phase");
        assertEq(_state(glauxAccount), initialState, "I-02: other paths left the state word unchanged");
    }

    // ============================================================================================ counter limits

    // I-02, I-05, I-07
    /// @notice From max - 1 the last spend and the last block apply; the next ones stop at Overflow (SPEND step 7,
    /// CONFIG step 10), after the checks of earlier steps and before the later ones, with no carry into the other
    /// counter or the flags.
    function test_I02_I05_I07_countersAtLimit() public {
        handler.counterNearLimit(0, 1);
        assertEq(uint256(_nonce(glauxAccount)), NONCE_MAX - 1, "harness: nonce at max - 1");
        handler.spend(0, 0, 0);
        assertEq(uint256(_nonce(glauxAccount)), NONCE_MAX, "the last spend applies");
        handler.spend(1, 0, 1);
        assertEq(handler.lastRevert(), errOverflow(), "SPEND step 7: nonce at max");
        handler.spendRejected(0, SPEND_FAULT_EXPIRED_ZERO, 1);
        assertEq(handler.lastRevert(), errExpired(), "SPEND step 3 precedes step 7");
        handler.spendRejected(0, SPEND_FAULT_COMMITMENT, 0);
        assertEq(handler.lastRevert(), errBadConfig(), "SPEND step 4 precedes step 7");
        handler.spendRejected(0, SPEND_FAULT_TRAILING, 0);
        assertEq(handler.lastRevert(), errBadEncoding(), "SPEND step 6 precedes step 7");
        handler.spendRejected(0, SPEND_FAULT_FOREIGN_SIGNER, 1);
        assertEq(handler.lastRevert(), errOverflow(), "SPEND step 7 precedes step 9");

        handler.counterNearLimit(1, 1);
        assertEq(uint256(_updateNonce(glauxAccount)), UPDATE_NONCE_MAX - 1, "harness: updateNonce at max - 1");
        handler.change(OP_SEED_REPLACE, 0, 0, _keySeed(KEY_MODE_FRESH, 0), 0);
        assertEq(uint256(_updateNonce(glauxAccount)), UPDATE_NONCE_MAX, "the last block applies");
        handler.change(OP_SEED_REPLACE, 1, 1, _keySeed(KEY_MODE_FRESH, 1), 1);
        assertEq(handler.lastRevert(), errOverflow(), "CONFIG step 10: updateNonce at max");
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_OLD_SALT, 0);
        assertEq(handler.lastRevert(), errBadConfig(), "CONFIG step 5 precedes step 10");
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_INDEX, 1);
        assertEq(handler.lastRevert(), errBadEncoding(), "CONFIG step 7 precedes step 10");
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_DUPLICATE, 0);
        assertEq(handler.lastRevert(), errDuplicate(), "CONFIG step 9 precedes step 10");
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_FOREIGN_SIGNER, 1);
        assertEq(handler.lastRevert(), errOverflow(), "CONFIG step 10 precedes step 11");
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_TRAILING, 0);
        assertEq(handler.lastRevert(), errOverflow(), "CONFIG step 10 precedes step 13");

        handler.counterNearLimit(0, 2);
        handler.counterNearLimit(1, 2);
        assertEq(handler.counterJumps(), 2, "the harness acts once per counter");
        _assertAccountFollowsModel();
    }

    // ============================================================================================ publication

    // I-07, I-11
    /// @notice publishConfig between the other paths of the handler, from the handler, the account itself and fresh
    /// addresses, value 0 and > 0 (spec §7.9; LIJ-03). Before any publication PUBLISHED_SLOT is 0 and an opening of
    /// no state of the account is BadConfig. The first publication of the current pair applies with the literal key
    /// of spec §5.4, every later one of that pair is Duplicate whatever the caller and the value, and a spend keeps the
    /// pair. After REPLACE, INIT_RESERVE and SEL_UPDATE_SPEND the slot keeps the last key until the new pair is
    /// published; a left opening is BadConfig (step 3 before step 4), also while the current pair is unpublished. An
    /// updateNonce moved by the harness gives the same opening a new pair. Rejections and the other entries leave the
    /// slot unchanged (the handler reads it before and after each of them).
    function test_I07_I11_publishConfigAcrossPaths() public {
        (uint256 firstKey, uint256 replaceKey) = _keyLiterals();
        assertEq(_published(), 0, "I-11: PUBLISHED_SLOT is zero before any publication");
        handler.publishConfig(PUBLISH_OPENING_STALE, PUBLISHER_HANDLER, 0);
        assertEq(handler.lastRevert(), errBadConfig(), "step 3: an opening of no state of the account");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_HANDLER, 0);
        assertEq(_published(), firstKey, "spec 5.4: key of the first pair");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_ACCOUNT, 1);
        assertEq(handler.lastRevert(), errDuplicate(), "step 4: second publication by the account itself, with value");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHERS + 2, 3);
        assertEq(handler.lastRevert(), errDuplicate(), "step 4: second publication by a fresh address, with value");
        handler.spend(0, 0, 1);
        handler.publishConfig(PUBLISH_OPENING_CURRENT, 2 * PUBLISHERS + 2, 0);
        assertEq(handler.lastRevert(), errDuplicate(), "step 4: a spend keeps the pair");

        handler.change(OP_SEED_REPLACE, 1, 0, _keySeed(KEY_MODE_FRESH, 2), 0);
        assertEq(handler.changesApplied(), 1, "the REPLACE applies");
        assertEq(_published(), firstKey, "I-11: the slot keeps the last key after REPLACE");
        handler.publishConfig(PUBLISH_OPENING_STALE, 3, 1);
        assertEq(handler.lastRevert(), errBadConfig(), "step 3 before step 4: the left opening, pair unpublished");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_ACCOUNT, 1);
        assertEq(_published(), replaceKey, "spec 5.4: key of the pair after REPLACE");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_HANDLER, 1);
        assertEq(handler.lastRevert(), errDuplicate(), "step 4: the pair after REPLACE is published");

        bool reserved = _publishAfterReserve(replaceKey);
        uint256 bundleKey = _publishAfterBundle();
        _publishAfterHarness(bundleKey & PQ_EPOCH_BITS);

        uint256 last = _published();
        handler.otherPath(0, 1);
        handler.spendRejected(0, SPEND_FAULT_COMMITMENT, 1);
        handler.changeRejected(0, 0, 0, CONFIG_FAULT_OLD_SALT, 0);
        handler.initReserveRejected(0, 0, 1);
        assertEq(_published(), last, "I-11: rejections and other entries keep the slot");

        assertEq(handler.publishesApplied(), reserved ? 5 : 4, "applied publications");
        assertEq(handler.publishesDuplicate(), reserved ? 5 : 6, "Duplicate publications");
        assertEq(handler.publishesBadConfig(), 4, "BadConfig publications");
        assertEq(handler.publishesByAccount(), 1, "a publication by the account itself applied");
        assertGt(handler.publishesWithValue(), 0, "a publication with value applied");
        _assertAccountFollowsModel();
    }

    /// @dev INIT_RESERVE applies while the vector holds fewer than two fingerprints and gives the pair (u + 1, e + 1);
    /// otherwise it is rejected and the pair stays published. A left opening two steps back is BadConfig.
    function _publishAfterReserve(uint256 replaceKey) internal returns (bool reserved) {
        handler.initReserve(0, 0, 0);
        reserved = handler.reservesApplied() == 1;
        assertEq(reserved, initialFingerprints < 2, "INIT_RESERVE applies iff the vector holds fewer than two");
        assertEq(_published(), replaceKey, "I-11: the slot keeps the last key after INIT_RESERVE");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHERS + 3, 1);
        if (reserved) {
            uint256 u = (replaceKey >> PUBLISH_NONCE_SHIFT) & UPDATE_NONCE_BITS;
            uint256 e = replaceKey & PQ_EPOCH_BITS;
            assertEq(_published(), _key(u + 1, e + 1), "spec 5.4: key of the pair after INIT_RESERVE");
        } else {
            assertEq(handler.lastRevert(), errDuplicate(), "step 4: a rejected INIT_RESERVE keeps the pair");
        }
        handler.publishConfig(PUBLISH_OPENING_STALE + 2, PUBLISHER_HANDLER, 0);
        assertEq(handler.lastRevert(), errBadConfig(), "step 3: an older left opening");
    }

    /// @dev SEL_UPDATE_SPEND with one REPLACE block keeps the slot; the opening before the bundle is BadConfig and the
    /// final one publishes once, under (updateNonce of the account, unchanged epoch). Returns that key.
    function _publishAfterBundle() internal returns (uint256 key) {
        uint256 before = _published();
        handler.updateAndSpend(0, 2, 7, 1);
        assertEq(handler.updateSpendsApplied(), 1, "the bundle applies");
        assertEq(_published(), before, "I-11: the slot keeps the last key after SEL_UPDATE_SPEND");
        handler.publishConfig(PUBLISH_OPENING_STALE, PUBLISHER_HANDLER, 0);
        assertEq(handler.lastRevert(), errBadConfig(), "step 3: the opening before the bundle");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHERS + 2, 1);
        key = _key(_updateNonce(glauxAccount), before & PQ_EPOCH_BITS);
        assertEq(_published(), key, "spec 5.4: key of the pair after the bundle");
    }

    /// @dev The harness puts the updateNonce at max - 1: the unchanged opening has a new pair, published once.
    function _publishAfterHarness(uint256 epoch) internal {
        handler.counterNearLimit(1, 1);
        assertEq(uint256(_updateNonce(glauxAccount)), UPDATE_NONCE_MAX - 1, "harness: updateNonce at max - 1");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_HANDLER, 0);
        assertEq(_published(), _key(UPDATE_NONCE_MAX - 1, epoch), "spec 5.4: key of the pair moved by the harness");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_ACCOUNT, 0);
        assertEq(handler.lastRevert(), errDuplicate(), "step 4: the pair moved by the harness is published");
    }

    /// @dev The literal keys of spec §5.4 for the concrete account: its first pair and the pair after one REPLACE.
    function _keyLiterals() internal pure virtual returns (uint256 first, uint256 afterReplace);

    // ========================================================================================== seeded sequence

    // I-02, I-04, I-05, I-07, I-11
    /// @notice A fixed pseudo-random sequence of the eight account actions before publishConfig, with the model
    /// checked after each step, so that a mixed sequence runs on every test run whatever the fuzzer draws. Its draws
    /// are kept as they were; publishConfig has its own seeded sequence below.
    function test_I02_I04_I05_I07_seededMixedSequence() public {
        // G-SEQ: a spend with approve and transfer first, so that every later rejection compares moved token state.
        handler.spend(0, SHAPE_TOKEN, 0);
        assertEq(handler.tokenSpendsApplied(), 1, "G-SEQ: the token spend applied");
        bytes32 r = keccak256(abi.encode("glaux.test.config-invariants.sequence", glauxAccount));
        for (uint256 i = 0; i < SEQUENCE_STEPS; i++) {
            r = keccak256(abi.encode(r, i));
            _step(uint256(r));
            _assertAccountFollowsModel();
        }
        assertGt(handler.spendsApplied(), 0, "the sequence applied a spend");
        assertGt(handler.changesApplied(), 0, "the sequence applied a block");
    }

    function _step(uint256 r) internal {
        uint256 action = r % SEQUENCE_ACTIONS;
        uint256 s1 = uint256(keccak256(abi.encode(r, 1)));
        uint256 s2 = uint256(keccak256(abi.encode(r, 2)));
        uint256 s3 = uint256(keccak256(abi.encode(r, 3)));
        uint256 s4 = uint256(keccak256(abi.encode(r, 4)));
        if (action == 0) handler.spend(s1, s2, s3);
        else if (action == 1) handler.spendRejected(s1, s2, s3);
        else if (action == 2) handler.change(s1, s2, s3, s4, r >> 128);
        else if (action == 3) handler.changeRejected(s1, s2, s3, s4, r >> 128);
        else if (action == 4) handler.otherPath(s1, s2);
        else if (action == 5) handler.initReserve(s1, s2, s3);
        else if (action == 6) handler.initReserveRejected(s1, s2, s3);
        else handler.updateAndSpend(s1, s2, s3, s4);
    }

    // I-07, I-11
    /// @notice A fixed pseudo-random sequence of publishConfig mixed with the spend, configuration and bundle actions
    /// and their rejections, with the model checked after each step (I-11 included). A first publication of the
    /// current pair runs before the draws, so that the sequence always starts from a published slot. The entries of
    /// otherPath are covered by the historical sequence and by their sweep, and are not drawn here.
    function test_I07_I11_seededSequenceWithPublication() public {
        handler.spend(0, SHAPE_TOKEN, 0);
        assertEq(handler.tokenSpendsApplied(), 1, "G-SEQ: the token spend applied");
        handler.publishConfig(PUBLISH_OPENING_CURRENT, PUBLISHER_HANDLER, 0);
        assertEq(handler.publishesApplied(), 1, "the first publication applies");
        _assertAccountFollowsModel();
        bytes32 r = keccak256(abi.encode("glaux.test.config-invariants.publish-sequence", glauxAccount));
        for (uint256 i = 0; i < SEQUENCE_STEPS; i++) {
            r = keccak256(abi.encode(r, i));
            _publishStep(uint256(r));
            _assertAccountFollowsModel();
        }
        uint256 attempts = handler.publishesApplied() + handler.publishesDuplicate() + handler.publishesBadConfig();
        assertGt(attempts, 1, "the sequence drew publishConfig");
    }

    function _publishStep(uint256 r) internal {
        uint256 action = r % PUBLISH_SEQUENCE_ACTIONS;
        uint256 s1 = uint256(keccak256(abi.encode(r, 1)));
        uint256 s2 = uint256(keccak256(abi.encode(r, 2)));
        uint256 s3 = uint256(keccak256(abi.encode(r, 3)));
        uint256 s4 = uint256(keccak256(abi.encode(r, 4)));
        if (action == 0) handler.spend(s1, s2, s3);
        else if (action == 1) handler.spendRejected(s1, s2, s3);
        else if (action == 2) handler.change(s1, s2, s3, s4, r >> 128);
        else if (action == 3) handler.changeRejected(s1, s2, s3, s4, r >> 128);
        else if (action == 4) handler.initReserve(s1, s2, s3);
        else if (action == 5) handler.initReserveRejected(s1, s2, s3);
        else if (action == 6) handler.updateAndSpend(s1, s2, s3, s4);
        else handler.publishConfig(s1, s2, s3);
    }
}

/// @notice n = 3, kinds 1, 2, 3, a PQ reserve of two fingerprints, both counters from zero.
contract ConfigInvariantsThreeSlotsTwoFingerprintsTest is ConfigInvariantsBase {
    function _spec() internal pure override returns (AccountSpec memory s) {
        s = CurveModel.defaultSpec(keccak256("glaux.test.config-invariants.three"), 3, [uint8(1), 2, 3, 0]);
    }

    /// @dev Spec 5.4 keys: updateNonce 0 then 1, pqEpoch 1.
    function _keyLiterals() internal pure override returns (uint256 first, uint256 afterReplace) {
        return (0x1000000000001, 0x1000100000001);
    }

    // I-02, I-04, I-05, I-07, I-11
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_I02_I04_I05_I07_accountFollowsModel() public view {
        _assertAccountFollowsModel();
    }
}

/// @notice n = 4, kinds 4, 3, 2, 1, no PQ reserve (root zero), counters not at zero.
contract ConfigInvariantsFourSlotsNoReserveTest is ConfigInvariantsBase {
    function _spec() internal pure override returns (AccountSpec memory s) {
        s = CurveModel.defaultSpec(keccak256("glaux.test.config-invariants.four"), 4, [uint8(4), 3, 2, 1]);
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        s.nonce = 5;
        s.updateNonce = 9;
    }

    /// @dev Spec 5.4 keys: updateNonce 9 then 10, pqEpoch 0.
    function _keyLiterals() internal pure override returns (uint256 first, uint256 afterReplace) {
        return (0x1000900000000, 0x1000a00000000);
    }

    // I-02, I-04, I-05, I-07, I-11
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_I02_I04_I05_I07_accountFollowsModel() public view {
        _assertAccountFollowsModel();
    }
}

/// @notice n = 3, kinds 2, 4, 1, a PQ reserve of one fingerprint, a nonce far from zero.
contract ConfigInvariantsThreeSlotsOneFingerprintTest is ConfigInvariantsBase {
    function _spec() internal pure override returns (AccountSpec memory s) {
        s = CurveModel.defaultSpec(keccak256("glaux.test.config-invariants.one"), 3, [uint8(2), 4, 1, 0]);
        s.keyIds[1] = 0;
        s.nonce = 1_000_000;
    }

    /// @dev Spec 5.4 keys: updateNonce 0 then 1, pqEpoch 1.
    function _keyLiterals() internal pure override returns (uint256 first, uint256 afterReplace) {
        return (0x1000000000001, 0x1000100000001);
    }

    // I-02, I-04, I-05, I-07, I-11
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_I02_I04_I05_I07_accountFollowsModel() public view {
        _assertAccountFollowsModel();
    }
}
