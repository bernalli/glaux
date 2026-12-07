// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp} from "../lib/Vote.sol";
import {GasMargin} from "../lib/GasMargin.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {ESig, ECall, EUpdate, EOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldBirth} from "../worlds/WorldBirth.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveRef,
    ReserveVerdict,
    ReserveOps,
    BindingSlhVerifierDouble
} from "./InitReserveFixture.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    ChangeRequest,
    ConfigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveFixture
} from "../spend/CurveFixture.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    MODE_PQ,
    LOCK,
    ROTATED,
    UPGRADED,
    ANCHORED,
    KeyChanged,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// Transitions of the curve configuration through SEL_CONFIG (spec 7.4, 7.6; CONFIG) on REPLACE, ADD and
// REMOVE blocks: the state word, event, storage writes and value of every successful change, the spends that follow
// it, the state guards, re-entry under LOCK, the fourth-slot property negatives, the last values of updateNonce, and
// the absence of partial effects after every rejection. Every account starts from the injected
// ANCHORED | ROTATED | high(c) state of the fixture and holds a token balance and an allowance on the ERC-20 fixture.
// Every negative names the CONFIG step (or SPEND step) that rejects it, says why the earlier steps pass, asserts
// the exact revert data with callvalue 0 and > 0, and checks that nothing was written or credited: state word, PQ
// root, balance and code of the account, no committed storage write, and the external state (token balances,
// allowance, recipient ETH) as before. The sequences spend with approve and transfer, and the rejected spends carry the
// same calls, so that an executed rejection would move that external state.
// Rejections do not assert "no account log": the log recorder also keeps the logs of reverted frames, so an account
// that emits before a later check fails would show a log that was never committed.
// S-08 and the fourth-slot negative "transition applied on a copy other than the signed one" run on two worlds
// (WorldSwap, chain ids differ): the account is born in each world by its journaled birth (salt 0, no reserve), and
// every change is a journaled action whose exact outcome is the oracle of that action. INIT_RESERVE (op 4) has its
// own file (ConfigInitReserve.t.sol); here it appears in the S-08 sequence of two reserve blocks delivered to a copy
// that lags behind (spec 7.5: a copy receives the missing op 4 blocks in order).

/// @dev The functions of the ERC-20 fixture that these tests call.
interface ITransitionsToken {
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address holder) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function fixtureSetBalance(address holder, uint256 amount) external;
    function fixtureSetAllowance(address owner, address spender, uint256 amount) external;
}

/// @notice Called by the account from inside a spend: calls the armed target with the armed value and payload and
/// records the outcome without reverting.
contract ConfigReentryProbe {
    address internal target;
    uint256 internal value;
    bytes internal payload;

    bool public lastOk;
    bytes public lastRet;
    uint256 public pokes;

    function arm(address target_, uint256 value_, bytes memory payload_) external {
        target = target_;
        value = value_;
        payload = payload_;
    }

    function poke() external {
        pokes++;
        (bool ok, bytes memory ret) = target.call{value: value}(payload);
        lastOk = ok;
        lastRet = ret;
    }
}

contract ConfigTransitionsTest is CurveFixture {
    uint8 internal constant REPLACE = GlauxEncoder.REPLACE;
    uint8 internal constant ADD = GlauxEncoder.ADD;
    uint8 internal constant REMOVE = GlauxEncoder.REMOVE;
    uint8 internal constant SLOT3 = 3;
    uint8 internal constant KINDS = 4;

    /// @dev Kind patterns 0-3 rotate kinds 1-4 over the slots (every kind at every slot); 4-7 repeat one kind.
    uint256 internal constant PATTERNS = 8;
    uint256 internal constant ROTATIONS = 4;
    uint256 internal constant VARIANTS = 4;
    uint256 internal constant FOURTH_TRANSITIONS = 3;

    /// @dev Signer pairs of the four variants over the rotation patterns: 4 x (3 + 6 + 3 + 6); without REMOVE 4 x 12.
    uint256 internal constant VARIANT_CASES = 72;
    uint256 internal constant VARIANT_TAIL_CASES = 48;
    /// @dev Signer pairs of ADD, REPLACE of slot 3 and REMOVE over the rotation patterns: 4 x (3 + 6 + 6); with a
    /// candidate key (no REMOVE) 4 x 9.
    uint256 internal constant FOURTH_CASES = 60;
    uint256 internal constant FOURTH_TAIL_CASES = 36;

    uint256 internal constant VALUE = 1 ether;
    uint256 internal constant PAY = 0.01 ether;
    uint256 internal constant TEST_FUNDS = 1_000_000 ether;
    uint256 internal constant ACCOUNT_FUNDS = 100 ether;
    /// @dev A recipient without code: a call to it touches no storage, so the spend's storage whitelist is global.
    address internal constant SINK = address(uint160(0xB0B1));
    /// @dev The ERC-20 fixture of the test world, and the spender of the account's allowance.
    address internal constant TOKEN = address(uint160(0xC001));
    address internal constant SPENDER = address(uint160(0xB0B2));
    string internal constant TOKEN_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    uint256 internal constant TOKEN_FUNDS = 1_000_000 ether;
    uint256 internal constant TOKEN_ALLOWANCE = 5 ether;
    uint256 internal constant TOKEN_PAY = 1 ether;
    /// @dev The allowance a rejected spend tries to set: no successful spend of this file sets it.
    uint256 internal constant ROGUE_ALLOWANCE = type(uint256).max;

    uint16 internal constant UPDATE_NONCE_LAST = uint16(UPDATE_NONCE_MAX);
    uint64 internal constant NONCE_LAST = uint64(NONCE_MAX);
    /// @dev Declared harness value of updateNonce for the replay and skip negatives.
    uint16 internal constant STALE_BASE = 9;

    uint8 internal constant HDR_RESERVED_BIT5 = 0x20;
    uint8 internal constant LOW_BIT = 0x01;
    uint256 internal constant SECP_KEY_LEN = 20;
    /// @dev Index bytes probed against the ADD and REMOVE index rule.
    uint256 internal constant INDEX_PROBES = 6;

    /// @dev The two worlds of the S-08 tests: chain ids differ (WorldSwap.begin refuses equal ones).
    uint8 internal constant WORLD_A = 0;
    uint8 internal constant WORLD_B = 1;
    uint64 internal constant CHAIN_A = 1001;
    uint64 internal constant CHAIN_B = 2002;
    uint64 internal constant BLOCK_A = 100;
    uint64 internal constant BLOCK_B = 200;
    /// @dev Sender and tx.origin of every world action; declared in the birth domain (its nonce moves).
    address internal constant PRESENTER = address(uint160(0xD0C1));
    /// @dev Fourth-slot transitions x rotation patterns of the S-08 sweeps; reserve sequences of the op 4 S-08 sweep.
    uint256 internal constant CROSS_CASES = 12;
    uint256 internal constant RESERVE_CROSS_CASES = 4;

    bytes32 internal constant SEED = keccak256("glaux.test.config-transitions");
    bytes32 internal constant FOREIGN_ROOT = keccak256("glaux.test.config-transitions.foreign-root");
    bytes32 internal constant FOREIGN_C = keccak256("glaux.test.config-transitions.foreign-c");

    /// @dev The valid transitions: REPLACE on three and four slots, ADD on three, REMOVE on four.
    enum Variant {
        ReplaceN3,
        ReplaceN4,
        AddN3,
        RemoveN4
    }

    /// @dev The transitions that touch the fourth slot: ADD (3 -> 4), REPLACE of slot 3, REMOVE (4 -> 3).
    enum Fourth {
        Add,
        ReplaceSlot3,
        Remove
    }

    /// @dev PQ root of a new account: zero, two key ids, four key ids.
    enum RootShape {
        None,
        Two,
        Four
    }

    /// @dev Fourth-slot property negatives. The last four need a candidate key (ADD and REPLACE only).
    enum Family {
        OneKeyTwice,
        SignatureZeroed,
        ForeignSigner,
        SamePointTwice,
        SameSlotTwice,
        ExactReplay,
        StaleOrSkippedNonce,
        OtherCopy,
        PredecessorConfiguration,
        PredecessorRoot,
        PredecessorUpdateNonce,
        RetiredKeySigns,
        RetiredOpening,
        CandidateRevealed,
        CandidateIsCurrentSlot,
        PossessionByOther,
        PossessionMissing
    }

    /// @dev One rejection per CONFIG step from 3 to 13 (steps 1-2 have their own sweeps).
    enum Rejection {
        HdrBit,
        Commitment,
        Op,
        OldSalt,
        PqRoot,
        Index,
        UpdateNonceMax,
        CurveSig,
        Trailing,
        NewKind,
        NullCandidate,
        DuplicateCandidate,
        Possession
    }

    /// @dev One fourth-slot case: the account, the request and the valid block it gives.
    struct Case {
        Acct a;
        ChangeRequest q;
        ConfigOp op;
    }

    /// @dev Committed STATE_SLOT writes of the account in one operation, in order.
    struct WriteTrace {
        uint256 writes;
        bytes32 first;
        bytes32 last;
    }

    /// @dev External state an account operation can move (C.4): token balances, allowance, recipient ETH.
    struct ExternalSnap {
        uint256 tokenBalance;
        uint256 sinkTokens;
        uint256 allowance;
        uint256 sinkBalance;
    }

    function setUp() public override {
        super.setUp();
        vm.deal(address(this), TEST_FUNDS);
        deployCodeTo(TOKEN_ARTIFACT, TOKEN);
    }

    // ================================================================= successful transitions (CONFIG 14)

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, REPLACE on three slots, rotated kinds, every signer pair, every
    // index and (over the patterns) every new kind. After each change a spend through the changed slot succeeds and
    // the replaced configuration neither spends nor changes.
    function test_CONFIG_14_replaceN3_rotatedKinds_everyPairIndexAndNewKind() public {
        assertEq(_sweepApply(Variant.ReplaceN3, 0, ROTATIONS), 36);
    }

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, REPLACE on three slots of one kind (same-curve signer pairs).
    function test_CONFIG_14_replaceN3_uniformKinds_everyPairIndexAndNewKind() public {
        assertEq(_sweepApply(Variant.ReplaceN3, ROTATIONS, PATTERNS), 36);
    }

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, REPLACE on four slots, rotated kinds.
    function test_CONFIG_14_replaceN4_rotatedKinds_everyPairIndexAndNewKind() public {
        assertEq(_sweepApply(Variant.ReplaceN4, 0, ROTATIONS), 96);
    }

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, REPLACE on four slots of one kind.
    function test_CONFIG_14_replaceN4_uniformKinds_everyPairIndexAndNewKind() public {
        assertEq(_sweepApply(Variant.ReplaceN4, ROTATIONS, PATTERNS), 96);
    }

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, fourth-slot property: ADD on every kind pattern, signer pair
    // and new kind; the four-slot configuration spends through slot 3.
    function test_CONFIG_14_addN3_everyKindPairAndNewKind_fourSlotsSpend() public {
        assertEq(_sweepApply(Variant.AddN3, 0, PATTERNS), 24);
    }

    // CONFIG 14, I-04, I-05, I-07, I-08, N8-1, fourth-slot property: REMOVE on every kind pattern and signer
    // pair (slot 3 among the signers or not); the three-slot configuration spends.
    function test_CONFIG_14_removeN4_everyKindAndPair_threeSlotsSpend() public {
        assertEq(_sweepApply(Variant.RemoveN4, 0, PATTERNS), 48);
    }

    // I-04 (curve part), CONFIG 14: every op on accounts whose PQ root is zero, from two key ids or from four.
    // PQ_ROOT_SLOT keeps its value, and the new opening commits X' over the same root (the spend after the change
    // checks it).
    function test_CONFIG_14_everyOp_rootZeroTwoOrFourKeyIds_rootSlotUnchanged() public {
        for (uint256 r = 0; r < 3; r++) {
            for (uint256 v = 0; v < VARIANTS; v++) {
                _rootShape(RootShape(r), Variant(v));
            }
        }
    }

    // CONFIG 14, SPEND 4: after each op every signer pair of the new configuration spends, and every signer pair
    // of the replaced configuration is rejected by the commitment check.
    function test_CONFIG_14_newConfiguration_everyPairSpends_everyOldPairRevertsBadConfig() public {
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                _everyPairAfter(Variant(v), p);
            }
        }
    }

    // CONFIG 14, I-08, S-06: REPLACE, ADD, REPLACE of slot 3 by itself, REPLACE signed by slot 3, REMOVE, REPLACE in
    // a row. Each change commits only the configuration it builds; updateNonce counts the changes, nonce the spends.
    function test_CONFIG_14_chainOfChanges_onlyTheLastConfigurationIsCommitted() public {
        for (uint256 p = 0; p < ROTATIONS; p++) {
            _chain(p);
        }
    }

    // (config part), N8-11: every valid block applies the same way with callvalue 0 and > 0: same state word,
    // same KeyChanged, the value credited. (Every negative of this file repeats with both values.)
    function test_F21_config_callValueZeroAndPositive_sameTransitionAndEvent() public {
        uint256 total;
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _bothValues(Variant(v), p);
            }
        }
        assertEq(total, VARIANT_CASES);
    }

    // I-07 (spend part), N8-3, I-05: spends of every kind pattern and signer pair, n = 3 and 4, with 0-2 calls and
    // callvalue 0 and > 0, read and write only STATE_SLOT (LOCK on during the calls, off at the end).
    function test_I07_spend_everyKindAndPair_writesOnlyStateSlot() public {
        for (uint256 p = 0; p < PATTERNS; p++) {
            _spendsOn(3, p);
            _spendsOn(4, p);
        }
    }

    // ===================================================================== state guards (CONFIG 1-2)

    // Every op and signer pair gives NoModule with UPGRADED at both call values (spec §8.1). The same block
    // applies with the bit cleared.
    function test_CONFIG_1_upgradedOn_everyOpAndPair_revertsBadState() public {
        assertEq(_sweepGuard(UPGRADED, true), VARIANT_CASES);
    }

    // CONFIG 1: MODE_PQ forced on.
    function test_CONFIG_1_modePqOn_everyOpAndPair_revertsBadState() public {
        assertEq(_sweepGuard(MODE_PQ, true), VARIANT_CASES);
    }

    // CONFIG 1, S-13 (config side), I-05: LOCK on rejects the block that applies with LOCK off.
    function test_CONFIG_1_lockOn_everyOpAndPair_revertsBadState() public {
        assertEq(_sweepGuard(LOCK, true), VARIANT_CASES);
    }

    // With LOCK, MODE_PQ and UPGRADED together, upgraded dispatch gives NoModule (spec §8.1).
    function test_CONFIG_1_allGuardFlagsOn_everyOpAndPair_revertsBadState() public {
        assertEq(_sweepGuard(LOCK | MODE_PQ | UPGRADED, true), VARIANT_CASES);
    }

    // CONFIG 2: ANCHORED cleared (ROTATED and the commitment kept).
    function test_CONFIG_2_anchoredOff_everyOpAndPair_revertsBadState() public {
        assertEq(_sweepGuard(ANCHORED, false), VARIANT_CASES);
    }

    // CONFIG 2: a clone whose state word is zero (never anchored).
    function test_CONFIG_2_stateWordZero_everyOpAndPair_revertsBadState() public {
        uint256 total;
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _stateZero(Variant(v), p);
            }
        }
        assertEq(total, VARIANT_CASES);
    }

    // Base state guards and upgraded dispatch (spec §8.1) reject empty, truncated, and overlong requests
    // before decoding the body.
    function test_CONFIG_1_2_guardBeforeAnyField_revertsBadState() public {
        for (uint256 v = 0; v < VARIANTS; v++) {
            _guardBeforeFields(Variant(v));
        }
    }

    // ====================================================================== re-entry under LOCK (S-12)

    // S-12 (config part), I-05: a call of a spend re-enters the account with a valid SEL_CONFIG of every op, with
    // value 0 and > 0. CONFIG step 1 finds LOCK on; the outer spend completes; the change applies afterwards.
    function test_CONFIG_1_badState_reentrantChangeDuringSpendEveryOp_S12() public {
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                _reentrantChange(Variant(v), p, p % 2 == 0 ? 0 : VALUE);
            }
        }
    }

    // S-12 (config part): under LOCK a malformed or unsigned change is BadState too (step 1 before steps 3, 11, 13);
    // outside the LOCK window the same bytes fail for their own cause.
    function test_CONFIG_1_badState_reentrantMalformedChange_S12() public {
        for (uint256 v = 0; v < VARIANTS; v++) {
            _reentrantMalformed(Variant(v));
        }
    }

    // ================================================================================ fourth slot (S-05)

    // S-05, fourth-slot property: ADD, REPLACE of slot 3 and REMOVE with one current key signing for both revealed
    // slots: one signer only.
    function test_CONFIG_11_badAuth_oneKeySignsForBothSlots_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.OneKeyTwice), FOURTH_CASES);
    }

    // S-05, fourth-slot property: one of the two signatures is zero (r = s = 0): one signature only.
    function test_CONFIG_11_badAuth_signatureZeroed_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.SignatureZeroed), FOURTH_CASES);
    }

    // S-05, fourth-slot property: the candidate key (ADD, REPLACE of slot 3) or the outgoing slot-3 key (REMOVE) signs
    // in place of a revealed slot. The new key never counts as a signer of its own entry.
    function test_CONFIG_11_badAuth_candidateOrOutgoingKeySignsForASlot_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.ForeignSigner), FOURTH_CASES);
    }

    // S-05, V-03, fourth-slot property: two slots hold one point (or one address) under sibling kinds; the change
    // signed by both counts one signer.
    function test_CONFIG_11_badAuth_samePointInTwoSlots_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.SamePointTwice), FOURTH_CASES);
    }

    // S-05, fourth-slot property: hdr names the same slot as both signers.
    function test_CONFIG_3_badEncoding_sameSlotTwiceInHeader_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.SameSlotTwice), FOURTH_CASES);
    }

    // S-05, fourth-slot property: the candidate is revealed in the opening as one of the signers.
    function test_CONFIG_3_badConfig_candidateRevealedAsSigner_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.CandidateRevealed), FOURTH_TAIL_CASES);
    }

    // S-05, V-15, fourth-slot property: the candidate equals a slot the block keeps.
    function test_CONFIG_9_duplicate_candidateIsCurrentSlot_fourthSlot_S05() public {
        assertEq(_sweepFourth(Family.CandidateIsCurrentSlot), FOURTH_TAIL_CASES);
    }

    // V-15, fourth-slot property: the possession signature is by another key, or zero.
    function test_CONFIG_12_badAuth_possessionNotByTheCandidate_fourthSlot_V15() public {
        assertEq(_sweepFourth(Family.PossessionByOther), FOURTH_TAIL_CASES);
    }

    // Fourth-slot property: the possession signature is missing.
    function test_CONFIG_9_badEncoding_possessionMissing_fourthSlot() public {
        assertEq(_sweepFourth(Family.PossessionMissing), FOURTH_TAIL_CASES);
    }

    // ======================================================== fourth slot: replay, epochs, copies (S-01..S-07)

    // S-01, fourth-slot property: the exact bytes of an applied change sent again.
    function test_CONFIG_3_badConfig_exactReplayAfterApply_fourthSlot_S01() public {
        assertEq(_sweepFourth(Family.ExactReplay), FOURTH_CASES);
    }

    // S-01, S-02, fourth-slot property: on the current configuration, a block signed for an older or the current
    // updateNonce (old epoch) or for updateNonce + 2 (skip); the block signed for updateNonce + 1 applies.
    function test_CONFIG_11_badAuth_staleOrSkippedUpdateNonce_fourthSlot_S02() public {
        assertEq(_sweepFourth(Family.StaleOrSkippedNonce), FOURTH_CASES);
    }

    // S-04, fourth-slot property: a key retired by REPLACE, or slot 3 removed by REMOVE, signs for a current slot.
    function test_CONFIG_11_badAuth_retiredOrRemovedKeySigns_fourthSlot_S04() public {
        assertEq(_sweepFourth(Family.RetiredKeySigns), FOURTH_CASES);
    }

    // S-04, fourth-slot property: after the transition, a change and a spend of the retired configuration (for REMOVE
    // the opening reveals the removed slot 3).
    function test_CONFIG_3_badConfig_retiredConfigurationOpening_fourthSlot_S04() public {
        assertEq(_sweepFourth(Family.RetiredOpening), FOURTH_CASES);
    }

    // S-07, fourth-slot property: the block opens another configuration (other salt, other opaque slot), or the
    // stored commitment belongs to another configuration.
    function test_CONFIG_3_badConfig_predecessorOfAnotherConfiguration_fourthSlot_S07() public {
        assertEq(_sweepFourth(Family.PredecessorConfiguration), FOURTH_CASES);
    }

    // S-07, fourth-slot property: the stored PQ root of the predecessor differs from the block's.
    function test_CONFIG_6_badConfig_predecessorRootAltered_fourthSlot_S07() public {
        assertEq(_sweepFourth(Family.PredecessorRoot), FOURTH_CASES);
    }

    // S-07, fourth-slot property: the stored updateNonce of the predecessor moved by one.
    function test_CONFIG_11_badAuth_predecessorUpdateNonceAltered_fourthSlot_S07() public {
        assertEq(_sweepFourth(Family.PredecessorUpdateNonce), FOURTH_CASES);
    }

    // Fourth-slot property, S-08 (single-world part): a block signed for one account, sent to another account whose
    // state holds the same commitment, counters and root.
    function test_CONFIG_11_badAuth_blockSignedForAnotherCopy_fourthSlot_S08() public {
        assertEq(_sweepFourth(Family.OtherCopy), FOURTH_CASES);
    }

    // S-08, fourth-slot property (transition applied on a copy other than the signed one): the account is born in two
    // worlds by its journaled birth, and world A applies a REPLACE of slot 0 first. ADD, REPLACE of slot 3 and REMOVE
    // signed on the state of A are rejected on the copy of B (still at its birth), and the same transition signed on
    // the birth state is rejected on A; each block applies on the copy whose state it signed (the change digest has no
    // chain id), and each is rejected again on the other copy afterwards.
    function test_CONFIG_3_badConfig_fourthSlotBlockOnACopyInAnotherState_S08() public {
        uint256 total;
        for (uint256 t = 0; t < FOURTH_TRANSITIONS; t++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                uint256 m = _worldMemMark();
                total += _crossWorldState(Fourth(t), p);
                _worldMemRelease(m);
            }
        }
        assertEq(total, CROSS_CASES);
    }

    // S-08, fourth-slot property: world B replaces slot 1 by its own key with the birth salt, so its copy holds the
    // birth commitment at updateNonce 1. The fourth-slot block signed on the birth state (updateNonce 1) passes
    // CONFIG steps 1-10 on B and fails step 11; it applies on A. The block signed for updateNonce 2 is rejected on A
    // (step 3: A holds the configuration of the first block) and applies on B.
    function test_CONFIG_11_badAuth_fourthSlotBlockOnACopyAtAnotherUpdateNonce_S08() public {
        uint256 total;
        for (uint256 t = 0; t < FOURTH_TRANSITIONS; t++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                uint256 m = _worldMemMark();
                total += _crossWorldNonce(Fourth(t), p);
                _worldMemRelease(m);
            }
        }
        assertEq(total, CROSS_CASES);
    }

    // S-08 (op 4), spec 7.5: the copy of A takes INIT_RESERVE root 0 -> 1 -> 2 (one fingerprint, then two). The copy
    // of B, still at root zero, rejects the second block at CONFIG step 3 (its opening commits the root of the
    // first); then it takes both blocks in order with the same bytes, and both copies hold the same state word and PQ
    // root. Each applied block is rejected again on each copy.
    function test_CONFIG_3_badConfig_reserveBlockAheadOfTheCopy_S08() public {
        uint256 total;
        for (uint256 p = 0; p < RESERVE_CROSS_CASES; p++) {
            uint256 m = _worldMemMark();
            total += _crossWorldReserve(p);
            _worldMemRelease(m);
        }
        assertEq(total, RESERVE_CROSS_CASES);
    }

    // Fourth-slot property, S-06: ADD and REMOVE on every index byte that breaks their rule, on three and four slots:
    // no path reaches two or five slots, and removal below three is impossible.
    function test_CONFIG_7_badEncoding_addOrRemoveOutsideCardinality_fourthSlot_S06() public {
        uint256 start = gasleft();
        for (uint256 p = 0; p < ROTATIONS; p++) {
            _cardinality(3, p);
            _cardinality(4, p);
        }
        _gasMargin("S06 addOrRemoveOutsideCardinality", start);
    }

    // Fourth-slot property: ADD, REPLACE of slot 3 and REMOVE delivered in hostile order are rejected until their
    // predecessor is applied; in strict order all three apply; every applied block is rejected afterwards.
    function test_CONFIG_3_badConfig_hostileDeliveryOrderUntilPredecessorApplied_fourthSlot() public {
        for (uint256 p = 0; p < ROTATIONS; p++) {
            _hostileOrder(p);
        }
    }

    // Fourth-slot property, S-05: the added key alone neither spends nor changes the configuration (SPEND step 9,
    // CONFIG step 11); with one current key it does both.
    function test_CONFIG_11_badAuth_slotThreeAloneNeitherChangesNorSpends_fourthSlot() public {
        for (uint256 p = 0; p < ROTATIONS; p++) {
            _slotThreeAlone(p);
        }
    }

    // ========================================================= no partial state after a rejection (S-09)

    // S-09: one rejection per CONFIG step on every op and signer pair, with callvalue 0 and > 0: state word, PQ
    // root, balance and code unchanged, no committed storage write, token balances, allowance and recipient ETH as
    // before.
    function test_CONFIG_3_badEncoding_hdrReservedBitNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.HdrBit), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_3_badConfig_commitmentMismatchNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.Commitment), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_4_badEncoding_opZeroNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.Op), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_5_badConfig_oldSaltMismatchNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.OldSalt), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_6_badConfig_storedRootDiffersNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.PqRoot), VARIANT_CASES);
    }

    // S-09, S-06.
    function test_CONFIG_7_badEncoding_indexBreaksRuleNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.Index), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_9_badEncoding_newKindZeroNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.NewKind), VARIANT_TAIL_CASES);
    }

    // S-09, V-08 (change part).
    function test_CONFIG_9_badConfig_nullSecpCandidateNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.NullCandidate), VARIANT_TAIL_CASES);
    }

    // S-09, V-15.
    function test_CONFIG_9_duplicate_candidateDuplicatesSlotNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.DuplicateCandidate), VARIANT_TAIL_CASES);
    }

    // S-09, S-21.
    function test_CONFIG_10_overflow_updateNonceAtMaxNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.UpdateNonceMax), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_11_badAuth_curveSignatureCorruptedNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.CurveSig), VARIANT_CASES);
    }

    // S-09.
    function test_CONFIG_12_badAuth_possessionCorruptedNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.Possession), VARIANT_TAIL_CASES);
    }

    // S-09, (config part).
    function test_CONFIG_13_badEncoding_trailingByteNoPartialState_S09() public {
        assertEq(_sweepRejection(Rejection.Trailing), VARIANT_CASES);
    }

    // =========================================================================== counters (S-21, I-02)

    // S-21 (updateNonce), I-02: from the declared state updateNonce = 2^16 - 2 the last change of every op and pair
    // applies without carry into the flags (MODE_PQ is the next bit), the spend nonce or the commitment; the next
    // change of every op is Overflow; spends keep running at updateNonce = 2^16 - 1.
    function test_CONFIG_10_overflow_nextAfterLastUpdateNonceApplies_S21() public {
        uint256 start = gasleft();
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                _lastUpdateNonce(Variant(v), p);
            }
        }
        _gasMargin("S21 nextAfterLastUpdateNonceApplies", start);
    }

    // S-21 (updateNonce): the declared state updateNonce = 2^16 - 1 (with the spend nonce at 0 or at 2^40 - 1) rejects
    // every op and pair, signed or with no valid signature, before any sum.
    function test_CONFIG_10_overflow_updateNonceAtMaxEveryOpAndPair_S21() public {
        uint256 total;
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _atMax(Variant(v), p);
            }
        }
        assertEq(total, VARIANT_CASES);
    }

    // I-02, S-21: with the spend nonce at 2^40 - 1 every op applies and leaves the nonce there; the spend of the new
    // configuration is still Overflow at SPEND step 7.
    function test_I02_config_spendNonceAtMax_changeAppliesWithoutTouchingIt() public {
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                _changeAtSpendMax(Variant(v), p);
            }
        }
    }

    // ============================================================================ successful-change drivers

    /// @notice Applies every case of `v` on the kind patterns [from, to) under a snapshot each. Returns the count.
    function _sweepApply(Variant v, uint256 from, uint256 to) internal returns (uint256 total) {
        uint8 n = _n(v);
        for (uint256 p = from; p < to; p++) {
            Acct memory a = _acct(keccak256(abi.encode("apply", v)), n, p);
            AccountSnap memory start = _snap(a.addr);
            for (uint8 i1 = 1; i1 < n; i1++) {
                for (uint8 i0 = 0; i0 < i1; i0++) {
                    total += _applyPair(a, v, i0, i1, p);
                }
            }
            _assertUnchanged(a.addr, start);
        }
    }

    /// @notice REPLACE: every index of the pair; ADD and REMOVE: index 3.
    function _applyPair(Acct memory a, Variant v, uint8 i0, uint8 i1, uint256 p) internal returns (uint256 total) {
        if (_opOf(v) != REPLACE) return _applyCase(a, v, i0, i1, SLOT3, p);
        for (uint8 j = 0; j < a.n; j++) {
            total += _applyCase(a, v, i0, i1, j, p);
        }
    }

    /// @notice Applies one case under a snapshot, spends through the changed slot and rejects the old configuration.
    function _applyCase(Acct memory a, Variant v, uint8 i0, uint8 i1, uint8 index, uint256 p)
        internal
        returns (uint256)
    {
        uint256 id = vm.snapshotState();
        ConfigOp memory op = _blockOf(a, _sweepReq(a, v, i0, i1, index, p));
        Acct memory next = _apply(a, op, (p + i0 + i1 + index) % 2 == 0 ? 0 : VALUE);
        _spendThrough(op, next);
        _assertOldConfigRejected(a, op);
        assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
        return 1;
    }

    /// @notice The new kind cycles with the pattern, so over four patterns every (pair, index) gets every new kind.
    function _sweepReq(Acct memory a, Variant v, uint8 i0, uint8 i1, uint8 index, uint256 p)
        internal
        pure
        returns (ChangeRequest memory)
    {
        uint256 slot = _pairIndex(i0, i1) * 4 + index;
        bytes32 tag = _tag("apply", a, slot);
        return _req(_opOf(v), i0, i1, index, _kindAt(p, slot), tag);
    }

    /// @notice A checked spend of the new configuration through the changed slot.
    function _spendThrough(ConfigOp memory op, Acct memory next) internal {
        (uint8 j0, uint8 j1) = _pairThrough(op, next);
        _spendChecked(next, j0, j1, 1, 0);
    }

    function _rootShape(RootShape r, Variant v) internal {
        uint256 p = uint256(v);
        Acct memory a = _acctWith(keccak256("root-shape"), _n(v), p, r, 0, 0);
        assertEq(_pqRootStored(a.addr) == bytes32(0), r == RootShape.None, "test: root shape");
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                uint256 id = vm.snapshotState();
                ConfigOp memory op = _variantBlock(a, v, i0, i1, p, "root-shape");
                _spendThrough(op, _apply(a, op, i1 % 2 == 0 ? 0 : VALUE));
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
            }
        }
    }

    function _everyPairAfter(Variant v, uint256 p) internal {
        uint8 n = _n(v);
        Acct memory a = _acct(keccak256(abi.encode("every-pair", v)), n, p);
        uint8 index = _opOf(v) == REPLACE ? uint8(p % n) : SLOT3;
        bytes32 tag = _tag("every-pair", a, 0);
        ConfigOp memory op = _blockOf(a, _req(_opOf(v), 0, n - 1, index, _kindAt(p, 1), tag));
        _spendEveryPair(_apply(a, op, 0));
        _rejectEveryOldPair(a);
    }

    function _chain(uint256 p) internal {
        Acct memory cur = _acct(keccak256("chain"), 3, p);
        address account = cur.addr;
        cur = _chainStep(cur, _req(REPLACE, 0, 1, 0, _kindAt(p, 1), _tag("chain", cur, 1)), 1);
        cur = _chainStep(cur, _req(ADD, 1, 2, SLOT3, _kindAt(p, 2), _tag("chain", cur, 2)), 2);
        cur = _chainStep(cur, _req(REPLACE, 2, SLOT3, SLOT3, _kindAt(p, 3), _tag("chain", cur, 3)), 3);
        cur = _chainStep(cur, _req(REPLACE, 0, SLOT3, 1, _kindAt(p, 4), _tag("chain", cur, 4)), 4);
        cur = _chainStep(cur, _req(REMOVE, 1, SLOT3, SLOT3, 0, _tag("chain", cur, 5)), 5);
        cur = _chainStep(cur, _req(REPLACE, 0, 2, 2, _kindAt(p, 6), _tag("chain", cur, 6)), 6);
        assertEq(uint256(_updateNonce(account)), 6, "chain: updateNonce counts the changes");
        assertEq(uint256(_nonce(account)), 6, "chain: nonce counts the spends");
    }

    /// @notice Applies the block of `q` on `cur`, rejects the replaced configuration (its spend carries the token
    /// batch) and spends with the new one through the changed slot with approve and transfer, so that every later
    /// rejection compares token balances and allowance that a spend has moved (G-SEQ).
    function _chainStep(Acct memory cur, ChangeRequest memory q, uint256 k) internal returns (Acct memory next) {
        ConfigOp memory b = _blockOf(cur, q);
        next = _apply(cur, b, k % 2 == 0 ? 0 : VALUE);
        _assertOldConfigRejected(cur, b);
        (uint8 j0, uint8 j1) = _pairThrough(b, next);
        _spendTokens(next, j0, j1);
    }

    function _bothValues(Variant v, uint256 p) internal returns (uint256 total) {
        Acct memory a = _acct(keccak256(abi.encode("F21", v)), _n(v), p);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                ConfigOp memory op = _variantBlock(a, v, i0, i1, p, "F21");
                uint256 id = vm.snapshotState();
                _apply(a, op, 0);
                uint256 withoutValue = _state(a.addr);
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
                id = vm.snapshotState();
                _apply(a, op, VALUE);
                assertEq(_state(a.addr), withoutValue, "callvalue changed the transition");
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
                total++;
            }
        }
    }

    function _spendsOn(uint8 n, uint256 p) internal {
        Acct memory a = _acct(keccak256("I07.spend"), n, p);
        for (uint8 i1 = 1; i1 < n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                _spendChecked(a, i0, i1, (p + i0 + i1) % 3, (p + i1) % 2 == 0 ? 0 : VALUE);
            }
        }
    }

    // ================================================================================== guard drivers

    function _sweepGuard(uint256 bits, bool on) internal returns (uint256 total) {
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _guardOnAccount(bits, on, Variant(v), p);
            }
        }
    }

    /// @notice Sets (`on`) or clears the bits of `bits` around each block of the account, then applies the last block
    /// with the state word restored: the guard was the only cause.
    function _guardOnAccount(uint256 bits, bool on, Variant v, uint256 p) internal returns (uint256 total) {
        Acct memory a = _acct(keccak256(abi.encode("guard", bits, on, v)), _n(v), p);
        bytes memory expected = on && (bits & UPGRADED) != 0 ? errNoModule() : errBadState();
        ConfigOp memory last;
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                last = _variantBlock(a, v, i0, i1, p, "guard");
                _setFlag(a.addr, bits, on);
                _reject(a.addr, _configCalldata(last), expected);
                _setFlag(a.addr, bits, !on);
                total++;
            }
        }
        _apply(a, last, VALUE);
    }

    function _stateZero(Variant v, uint256 p) internal returns (uint256 total) {
        Acct memory a = _acct(keccak256(abi.encode("state-zero", v)), _n(v), p);
        uint256 st = _state(a.addr);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                ConfigOp memory op = _variantBlock(a, v, i0, i1, p, "state-zero");
                _setState(a.addr, 0);
                // Step 2: ANCHORED is off in a zero state word; no field is read.
                _reject(a.addr, _configCalldata(op), errBadState());
                _setState(a.addr, st);
                total++;
            }
        }
    }

    function _guardBeforeFields(Variant v) internal {
        Acct memory a = _acct(keccak256("guard.fields"), _n(v), uint256(v));
        bytes memory full = _configCalldata(_variantBlock(a, v, 0, 1, uint256(v), "guard.fields"));
        uint256 st = _state(a.addr);
        uint256[5] memory states = [st | LOCK, st | MODE_PQ, st | UPGRADED, st & ~ANCHORED, uint256(0)];
        for (uint256 i = 0; i < states.length; i++) {
            _setState(a.addr, states[i]);
            _rejectBodies(a.addr, full, (states[i] & UPGRADED) != 0 ? errNoModule() : errBadState());
        }
        _setState(a.addr, st);
    }

    function _rejectBodies(address account, bytes memory full, bytes memory expected) internal {
        _reject(account, abi.encodePacked(GlauxEncoder.CONFIG), expected);
        _reject(account, abi.encodePacked(GlauxEncoder.CONFIG, uint8(0xff)), expected);
        _reject(account, GlauxEncoder.prefix(full, full.length / 2), expected);
        _reject(account, CurveOps.appendByte(full, 0), expected);
    }

    // =================================================================================== re-entry drivers

    function _reentrantChange(Variant v, uint256 p, uint256 value) internal {
        Acct memory a = _acct(keccak256(abi.encode("S12.change", v)), _n(v), p);
        ConfigOp memory inner = _variantBlock(a, v, 0, a.n - 1, p, "S12.change");
        ConfigReentryProbe probe = _probe(a.addr, value, _configCalldata(inner));
        // Inside the spend's call the account holds LOCK: step 1 rejects the inner change, the probe records it.
        _spendThroughProbe(a, probe);
        _assertProbeRejected(probe, errBadState(), value);
        // Outside the LOCK window the same block applies: LOCK was the only cause.
        _apply(a, inner, 0);
    }

    function _reentrantMalformed(Variant v) internal {
        Acct memory a = _acct(keccak256("S12.malformed"), _n(v), uint256(v));
        ConfigOp memory op = _variantBlock(a, v, 0, 1, uint256(v), "S12.malformed");
        bytes memory trailing = CurveOps.appendByte(_configCalldata(op), 0);
        op.u.sig0 = _zeroed(op.u.sig0);
        op.u.sig1 = _zeroed(op.u.sig1);
        bytes[3] memory payloads = [abi.encodePacked(GlauxEncoder.CONFIG), _configCalldata(op), trailing];
        // Without LOCK: step 3 cannot read the opening; step 11 finds no valid signature; step 13 the trailing byte.
        bytes[3] memory unlocked = [errBadEncoding(), errBadAuth(), errBadEncoding()];
        for (uint256 i = 0; i < payloads.length; i++) {
            ConfigReentryProbe probe = _probe(a.addr, 0, payloads[i]);
            _spendThroughProbe(a, probe);
            _assertProbeRejected(probe, errBadState(), 0);
            _reject(a.addr, payloads[i], unlocked[i]);
        }
    }

    function _probe(address account, uint256 value, bytes memory payload) internal returns (ConfigReentryProbe probe) {
        probe = new ConfigReentryProbe();
        probe.arm(account, value, payload);
        vm.deal(address(probe), value);
    }

    /// @notice A spend of slots 0 and 1 whose only call pokes the probe. Checks the spend completed with the account
    /// unchanged apart from nonce + 1, LOCK set during the calls and cleared at the end.
    /// @dev No log check: the probe's re-entry is refused, a reverted frame of the account whose logs Foundry keeps in
    /// the recording, so the account logs of this spend are no evidence. Completion is proven by the state word.
    function _spendThroughProbe(Acct memory a, ConfigReentryProbe probe) internal {
        bytes memory poke = abi.encodeCall(ConfigReentryProbe.poke, ());
        SpendOp memory op = _spendOp(a, 0, 1, CurveOps.oneCall(address(probe), 0, poke));
        AccountSnap memory pre = _snap(a.addr);
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, 0, _spendCalldata(op));
        // The probe writes its own storage; only the account's accesses are held to the whitelist.
        WriteTrace memory w = _whitelist(vm.stopAndReturnStateDiff(), a.addr, false, false);
        uint256 expected = CurveRef.stateAfterSpend(pre.state);
        assertEq(w.first, bytes32(expected | LOCK), "S-12: the calls ran without LOCK");
        assertEq(_state(a.addr), expected, "S-12: the re-entered change left a trace");
        assertEq(CurveRef.flagsOf(_state(a.addr)), ANCHORED | ROTATED, "I-05: flags after the spend");
        assertEq(_pqRootStored(a.addr), pre.pqRoot, "S-12: PQ root moved");
        assertEq(a.addr.balance, pre.balance, "S-12: account balance moved");
    }

    function _assertProbeRejected(ConfigReentryProbe probe, bytes memory err, uint256 value) internal view {
        assertEq(probe.pokes(), 1, "S-12: the spend did not call the probe once");
        assertFalse(probe.lastOk(), "S-12: the re-entered change succeeded");
        assertEq(probe.lastRet(), err, "S-12: re-entry revert data");
        assertEq(address(probe).balance, value, "S-12: the re-entry value was not returned");
    }

    // ================================================================================ fourth-slot drivers

    function _sweepFourth(Family f) internal returns (uint256 total) {
        for (uint256 t = 0; t < FOURTH_TRANSITIONS; t++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _fourthOnPattern(f, Fourth(t), p);
            }
        }
    }

    function _fourthOnPattern(Family f, Fourth t, uint256 p) internal returns (uint256 total) {
        Acct memory a = _acct(keccak256(abi.encode("fourth", f, t)), t == Fourth.Add ? 3 : 4, p);
        AccountSnap memory start = _snap(a.addr);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                uint256 id = vm.snapshotState();
                Case memory c = _fourthCase(a, t, i0, i1, p);
                if (_runFamily(f, c)) total++;
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
            }
        }
        _assertUnchanged(a.addr, start);
    }

    /// @notice The valid block of transition `t` on slot 3, signed by slots i0 < i1; the candidate kind cycles with the
    /// pattern and the pair.
    function _fourthCase(Acct memory a, Fourth t, uint8 i0, uint8 i1, uint256 p) internal view returns (Case memory c) {
        uint8 op = t == Fourth.Add ? ADD : (t == Fourth.Remove ? REMOVE : REPLACE);
        uint256 pair = _pairIndex(i0, i1);
        bytes32 tag = _tag("fourth", a, pair);
        c.a = a;
        c.q = _req(op, i0, i1, SLOT3, _kindAt(p, pair), tag);
        c.op = _blockOf(a, c.q);
    }

    function _runFamily(Family f, Case memory c) internal returns (bool) {
        if (f == Family.OneKeyTwice) _famOneKeyTwice(c);
        else if (f == Family.SignatureZeroed) _famSignatureZeroed(c);
        else if (f == Family.ForeignSigner) _famForeignSigner(c);
        else if (f == Family.SamePointTwice) _famSamePointTwice(c);
        else if (f == Family.SameSlotTwice) _famSameSlotTwice(c);
        else if (f == Family.ExactReplay) _famExactReplay(c);
        else if (f == Family.StaleOrSkippedNonce) _famStaleOrSkipped(c);
        else if (f == Family.OtherCopy) _famOtherCopy(c);
        else if (f == Family.PredecessorConfiguration) _famPredecessorConfiguration(c);
        else if (f == Family.PredecessorRoot) _famPredecessorRoot(c);
        else if (f == Family.PredecessorUpdateNonce) _famPredecessorUpdateNonce(c);
        else if (f == Family.RetiredKeySigns) _famRetiredKeySigns(c);
        else if (f == Family.RetiredOpening) _famRetiredOpening(c);
        else if (c.q.op == REMOVE) return false;
        else if (f == Family.CandidateRevealed) _famCandidateRevealed(c);
        else if (f == Family.CandidateIsCurrentSlot) _famCandidateIsCurrentSlot(c);
        else if (f == Family.PossessionByOther) _famPossessionByOther(c);
        else _famPossessionMissing(c);
        return true;
    }

    function _famOneKeyTwice(Case memory c) internal {
        EUpdate memory u = c.op.u;
        ESig memory sig1 = u.sig1;
        VoteOp memory t = CurveOps.configVote(c.a.addr, c.op);
        // Steps 1-10 pass: each signature keeps the length of its revealed kind. Step 11: one key signed for both
        // slots, so slot i1 (then slot i0) has no valid signature.
        u.sig1 = CurveSigner.signOpeningVote(c.a.sks[u.opening.i0], c.a.addr, t, u.opening, 1);
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
        u.sig1 = sig1;
        u.sig0 = CurveSigner.signOpeningVote(c.a.sks[u.opening.i1], c.a.addr, t, u.opening, 0);
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famSignatureZeroed(Case memory c) internal {
        EUpdate memory u = c.op.u;
        ESig memory sig1 = u.sig1;
        // Steps 1-10 pass (the zero signature keeps its length); step 11: r = s = 0 is no signature.
        u.sig1 = _zeroed(sig1);
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
        u.sig1 = sig1;
        u.sig0 = _zeroed(u.sig0);
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famForeignSigner(Case memory c) internal {
        EUpdate memory u = c.op.u;
        // ADD and REPLACE: the candidate's key. REMOVE: the key of the slot being removed, signing for another slot.
        uint256 sk = c.q.op == REMOVE ? c.a.sks[SLOT3] : c.op.newSk;
        ESig memory sig0 = u.sig0;
        VoteOp memory t = CurveOps.configVote(c.a.addr, c.op);
        u.sig0 = CurveSigner.signOpeningVote(sk, c.a.addr, t, u.opening, 0);
        // Steps 1-10 pass; step 11: the signature for slot i0 is not by the key of slot i0.
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
        u.sig0 = sig0;
        // For REMOVE signed by slot 3 itself, the slot-3 signature in place of sig1 is the valid one.
        if (c.q.op == REMOVE && u.opening.i1 == SLOT3) return;
        u.sig1 = CurveSigner.signOpeningVote(sk, c.a.addr, t, u.opening, 1);
        // Step 11: same cause for slot i1 (for REPLACE of slot 3 by its signer: the new key signs its own entry).
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famSamePointTwice(Case memory c) internal {
        uint8 i0 = c.q.i0;
        uint8 i1 = c.q.i1;
        // Inject a pre-existing repeated material to exercise the signer check independently of admission.
        Acct memory b = CurveModel.withSlot(c.a, i1, _sibling(c.a.kinds[i0]), c.a.sks[i0], c.a.salt);
        _setState(b.addr, CurveRef.withCommitment(_state(b.addr), b.c));
        ConfigOp memory op = _blockOf(b, c.q);
        // Steps 1-10 pass on the new configuration and both signatures are valid; step 11: the two revealed keys are
        // one point (or one address), so they count as one signer.
        _reject(b.addr, _configCalldata(op), errBadAuth());
    }

    function _famSameSlotTwice(Case memory c) internal {
        bytes memory data = _configCalldata(c.op);
        EOpening memory o = c.op.u.opening;
        uint256 hdrAt = CurveOps.SELECTOR_LEN;
        // Steps 1-2 pass; step 3: hdr names one slot as both signers (i0 == i1).
        _reject(
            c.a.addr, GlauxEncoder.withByte(data, hdrAt, uint8(GlauxEncoder.hdrByte(o.n, o.i0, o.i0))), errBadEncoding()
        );
        _reject(
            c.a.addr, GlauxEncoder.withByte(data, hdrAt, uint8(GlauxEncoder.hdrByte(o.n, o.i1, o.i1))), errBadEncoding()
        );
    }

    function _famExactReplay(Case memory c) internal {
        _apply(c.a, c.op, 0);
        // Steps 1-2 pass; step 3: the opening commits the configuration the block replaced.
        _reject(c.a.addr, _configCalldata(c.op), errBadConfig());
    }

    function _famStaleOrSkipped(Case memory c) internal {
        // Declared harness state: updateNonce = STALE_BASE, so the next block must sign STALE_BASE + 1.
        _setUpdateNonce(c.a.addr, STALE_BASE);
        _rejectSignedFor(c, STALE_BASE - 1);
        _rejectSignedFor(c, STALE_BASE);
        _rejectSignedFor(c, STALE_BASE + 2);
        c.op.updateNonce = STALE_BASE + 1;
        CurveOps.signConfig(c.a, c.op);
        _apply(c.a, c.op, VALUE);
    }

    function _rejectSignedFor(Case memory c, uint16 updateNonce) internal {
        c.op.updateNonce = updateNonce;
        CurveOps.signConfig(c.a, c.op);
        // Steps 1-10 pass; step 11: the account verifies the digest of updateNonce + 1, not of this value.
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famOtherCopy(Case memory c) internal {
        bytes32 seed = _tag("copy", c.a, _pairIndex(c.q.i0, c.q.i1));
        AccountSpec memory s = CurveModel.defaultSpec(seed, c.a.n, c.a.kinds);
        Acct memory copy = _createAccount(s);
        _setState(copy.addr, _state(c.a.addr));
        _setPqRoot(copy.addr, c.a.pqRoot);
        // Steps 1-10 pass on the copy: its state holds the same commitment, counters and root. Step 11: the digest
        // (and the kind 4 domain) names the signed account.
        _reject(copy.addr, _configCalldata(c.op), errBadAuth());
        // The copy of the same account in a second world, in another state: the S-08 tests on two worlds.
        _apply(c.a, c.op, 0);
    }

    function _famPredecessorConfiguration(Case memory c) internal {
        Acct memory otherSalt = CurveModel.copy(c.a);
        otherSalt.salt = _freshSalt(_tag("predecessor salt", c.a, 0));
        CurveModel.recommit(otherSalt);
        // Steps 1-2 pass; step 3: the opening (another salt, so another X) commits no configuration of the account.
        _reject(c.a.addr, _configCalldata(_blockOf(otherSalt, c.q)), errBadConfig());

        Acct memory otherSlot = CurveModel.copy(c.a);
        otherSlot.slotHashes[_opaqueSlot(c.a.n, c.q.i0, c.q.i1)] = _tag("predecessor slot", c.a, 0);
        CurveModel.recommit(otherSlot);
        // Step 3: an opaque slot hash of another configuration.
        _reject(c.a.addr, _configCalldata(_blockOf(otherSlot, c.q)), errBadConfig());

        _setState(c.a.addr, CurveRef.withCommitment(_state(c.a.addr), FOREIGN_C));
        // Step 3: the valid block, but the stored commitment is another configuration's.
        _reject(c.a.addr, _configCalldata(c.op), errBadConfig());
    }

    function _famPredecessorRoot(Case memory c) internal {
        _setPqRoot(c.a.addr, FOREIGN_ROOT);
        // Steps 1-5 pass (the block's pqRoot and oldSalt open X); step 6: the stored root differs.
        _reject(c.a.addr, _configCalldata(c.op), errBadConfig());
        _setPqRoot(c.a.addr, 0);
        // Step 6: the block carries the account's non-zero root, the stored root is zero.
        _reject(c.a.addr, _configCalldata(c.op), errBadConfig());
    }

    function _famPredecessorUpdateNonce(Case memory c) internal {
        _setUpdateNonce(c.a.addr, _updateNonce(c.a.addr) + 1);
        // Steps 1-10 pass; step 11: the block signs the updateNonce of the unaltered predecessor.
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famRetiredKeySigns(Case memory c) internal {
        if (c.q.op == REMOVE) {
            _removedKeySigns(c);
            return;
        }
        uint8 i1 = c.q.i1;
        ChangeRequest memory retire = _req(REPLACE, c.q.i0, i1, i1, c.a.kinds[i1], _tag("retire", c.a, i1));
        Acct memory b = _apply(c.a, _blockOf(c.a, retire), 0);
        ConfigOp memory op = _blockOf(b, c.q);
        op.u.sig1 = CurveSigner.signOpeningVote(c.a.sks[i1], b.addr, CurveOps.configVote(b.addr, op), op.u.opening, 1);
        // Steps 1-10 pass on the current opening; step 11: slot i1 is signed by the key it held before the REPLACE.
        _reject(b.addr, _configCalldata(op), errBadAuth());
    }

    function _removedKeySigns(Case memory c) internal {
        Acct memory b = _apply(c.a, c.op, 0);
        ConfigOp memory op = _blockOf(b, _req(REPLACE, 1, 2, 0, b.kinds[0], _tag("removed", b, 0)));
        op.u.sig1 =
            CurveSigner.signOpeningVote(c.a.sks[SLOT3], b.addr, CurveOps.configVote(b.addr, op), op.u.opening, 1);
        // Steps 1-10 pass on the three-slot opening; step 11: the removed fourth key signs for slot 2.
        _reject(b.addr, _configCalldata(op), errBadAuth());
    }

    function _famRetiredOpening(Case memory c) internal {
        _apply(c.a, c.op, 0);
        uint8 i0 = c.q.i0;
        uint8 i1 = c.q.i1;
        ConfigOp memory old = _blockOf(c.a, _req(REPLACE, i0, i1, i0, c.a.kinds[i0], _tag("retired", c.a, 0)));
        // Steps 1-2 pass; step 3: a change of the retired configuration, signed for the current updateNonce, opens a
        // configuration that is no longer committed (for REMOVE and REPLACE of slot 3, it may reveal the old slot 3).
        _reject(c.a.addr, _configCalldata(old), errBadConfig());
        _rejectOldSpend(c.a, i0, i1);
    }

    function _famCandidateRevealed(Case memory c) internal {
        EUpdate memory u = c.op.u;
        u.opening.kind1 = u.newKind;
        u.opening.key1 = u.newKey;
        u.sig1 = CurveSigner.signOpeningVote(c.op.newSk, c.a.addr, CurveOps.configVote(c.a.addr, c.op), u.opening, 1);
        // Steps 1-2 pass; step 3: with the candidate in slot i1 the opening commits no configuration of the account.
        _reject(c.a.addr, _configCalldata(c.op), errBadConfig());
    }

    function _famCandidateIsCurrentSlot(Case memory c) internal {
        for (uint8 k = 0; k < SLOT3; k++) {
            ChangeRequest memory q =
                _reqWithKey(c.q.op, c.q.i0, c.q.i1, SLOT3, c.a.kinds[k], c.a.sks[k], _tag("duplicate", c.a, k));
            // Steps 1-8 pass; step 9: slotHash(candidate) equals the hash of slot k, which the block keeps.
            _reject(c.a.addr, _configCalldata(_blockOf(c.a, q)), errDuplicate());
        }
    }

    function _famPossessionByOther(Case memory c) internal {
        EUpdate memory u = c.op.u;
        ESig memory possession = u.newSig;
        u.newSig = CurveOps.signCandidate(c.a.addr, c.op, u.newKind, c.a.sks[u.opening.i0]);
        // Steps 1-11 pass (both current signatures are valid); step 12: the possession signature is a current key's.
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
        u.newSig = _zeroed(possession);
        // Step 12: r = s = 0.
        _reject(c.a.addr, _configCalldata(c.op), errBadAuth());
    }

    function _famPossessionMissing(Case memory c) internal {
        bytes memory data = _configCalldata(c.op);
        ConfigLayout memory l = CurveOps.configLayout(c.op.u);
        // Steps 1-8 pass and newKind, newKey parse; step 9 reads the possession signature past the calldata end.
        _reject(c.a.addr, GlauxEncoder.prefix(data, l.newSig.at), errBadEncoding());
    }

    function _cardinality(uint8 n, uint256 p) internal {
        Acct memory a = _acct(keccak256("fourth.cardinality"), n, p);
        for (uint8 i1 = 1; i1 < n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                for (uint256 k = 0; k < INDEX_PROBES; k++) {
                    uint8 index = _indexProbe(k);
                    if (!(n == 3 && index == SLOT3)) _rejectIndex(a, ADD, i0, i1, index);
                    if (!(n == 4 && index == SLOT3)) _rejectIndex(a, REMOVE, i0, i1, index);
                }
            }
        }
        // The cardinality did not move: an opening of n slots still spends.
        _spendChecked(a, 0, n - 1, 1, 0);
    }

    function _rejectIndex(Acct memory a, uint8 op, uint8 i0, uint8 i1, uint8 index) internal {
        uint256 slot = uint256(op) * 4096 + _pairIndex(i0, i1) * 256 + index;
        bytes32 tag = _tag("cardinality", a, slot);
        ConfigOp memory b = _blockOf(a, _req(op, i0, i1, index, _kindAt(slot, 0), tag));
        assertEq(uint256(b.next.n), 0, "test: the block must break its index rule");
        // Steps 1-6 pass (opening, signatures, fields, X, root); step 7: ADD needs n = 3 and index 3, REMOVE n = 4 and
        // index 3.
        _reject(a.addr, _configCalldata(b), errBadEncoding());
    }

    function _hostileOrder(uint256 p) internal {
        Acct memory a = _acct(keccak256("fourth.order"), 3, p);
        uint16 un = _updateNonce(a.addr);
        ConfigOp memory b1 = _blockAt(a, _req(ADD, 0, 1, SLOT3, _kindAt(p, 1), _tag("order", a, 1)), un);
        ConfigOp memory b2 =
            _blockAt(b1.next, _req(REPLACE, 1, SLOT3, SLOT3, _kindAt(p, 2), _tag("order", a, 2)), un + 1);
        ConfigOp memory b3 = _blockAt(b2.next, _req(REMOVE, 0, SLOT3, SLOT3, 0, _tag("order", a, 3)), un + 2);
        // Steps 1-2 pass; step 3: b3 and b2 open configurations the account does not hold yet.
        _reject(a.addr, _configCalldata(b3), errBadConfig());
        _reject(a.addr, _configCalldata(b2), errBadConfig());
        _apply(a, b1, 0);
        // G-SEQ: a spend with approve and transfer between the changes; the rejections below compare against it.
        _spendTokens(b1.next, 0, SLOT3);
        // Step 3: b3 is still ahead; b1 opens the configuration it replaced.
        _reject(a.addr, _configCalldata(b3), errBadConfig());
        _reject(a.addr, _configCalldata(b1), errBadConfig());
        _apply(b1.next, b2, VALUE);
        _reject(a.addr, _configCalldata(b1), errBadConfig());
        _reject(a.addr, _configCalldata(b2), errBadConfig());
        _apply(b2.next, b3, 0);
        _reject(a.addr, _configCalldata(b1), errBadConfig());
        _reject(a.addr, _configCalldata(b2), errBadConfig());
        _reject(a.addr, _configCalldata(b3), errBadConfig());
        _spendTokens(b3.next, 0, 2);
        assertEq(uint256(_updateNonce(a.addr)), uint256(un) + 3, "order: updateNonce after three changes");
    }

    function _slotThreeAlone(uint256 p) internal {
        Acct memory a = _acct(keccak256("fourth.alone"), 3, p);
        Acct memory b = _apply(a, _blockOf(a, _req(ADD, 0, 1, SLOT3, _kindAt(p, 0), _tag("alone", a, 0))), 0);
        for (uint8 j = 0; j < SLOT3; j++) {
            _rejectSlotThreeAlone(b, j);
        }
        // Equal powers: slot 3 with one current key spends and removes slot 3.
        _spendChecked(b, 0, SLOT3, 1, 0);
        _apply(b, _blockOf(b, _req(REMOVE, 1, SLOT3, SLOT3, 0, _tag("alone", b, 1))), VALUE);
    }

    function _rejectSlotThreeAlone(Acct memory b, uint8 j) internal {
        SpendOp memory s = _spendOp(b, j, SLOT3, _rejectedCalls());
        s.sig0 = CurveSigner.signOpeningVote(b.sks[SLOT3], b.addr, CurveOps.spendVote(b.addr, s), s.opening, 0);
        // SPEND steps 1-8 pass; step 9: the signature for slot j is the fourth key's.
        _reject(b.addr, _spendCalldata(s), errBadAuth());
        s.sig0 = _zeroed(s.sig0);
        // SPEND step 9: slot j gives no signature, the fourth key signs alone.
        _reject(b.addr, _spendCalldata(s), errBadAuth());
        ConfigOp memory r = _blockOf(b, _req(REPLACE, j, SLOT3, j, b.kinds[j], _tag("alone", b, 2 + j)));
        r.u.sig0 = CurveSigner.signOpeningVote(b.sks[SLOT3], b.addr, CurveOps.configVote(b.addr, r), r.u.opening, 0);
        // CONFIG steps 1-10 pass; step 11: the fourth key signs for slot j too.
        _reject(b.addr, _configCalldata(r), errBadAuth());
    }

    // ============================================================================ S-08 drivers (two worlds)

    /// @notice One case of the copy-in-another-state sweep. Returns 1.
    function _crossWorldState(Fourth t, uint256 p) internal returns (uint256) {
        (WorldSwap.Session memory s, Acct memory a) =
            _bornInBoth(keccak256(abi.encode("S08.state", t)), t == Fourth.Add ? 3 : 4, p);
        // World A moves first: slot 0 takes a fresh key, signed by slots 1 and 2.
        Acct memory b = _worldApply(s, WORLD_A, a, _firstReplace(a, p));
        ChangeRequest memory q = _crossFourthReq(t, a, p);
        ConfigOp memory onA = _blockAt(b, q, 1);
        ConfigOp memory onBirth = _blockAt(a, q, 0);
        // Steps 1-2 pass on B; step 3: the opening commits the configuration that A holds after `first`.
        _worldReject(s, WORLD_B, a.addr, _configCalldata(onA), errBadConfig());
        // Steps 1-2 pass on A; step 3: the opening commits the birth configuration, which A replaced.
        _worldReject(s, WORLD_A, a.addr, _configCalldata(onBirth), errBadConfig());
        {
            Acct memory nextA = _worldApply(s, WORLD_A, b, onA);
            Acct memory nextB = _worldApply(s, WORLD_B, a, onBirth);
            assertEq(uint256(nextA.n), uint256(nextB.n), "S-08: the two copies differ in cardinality");
        }
        // Step 3 on each copy: the block of the other copy opens a configuration this copy never held.
        _worldReject(s, WORLD_B, a.addr, _configCalldata(onA), errBadConfig());
        _worldReject(s, WORLD_A, a.addr, _configCalldata(onBirth), errBadConfig());
        return 1;
    }

    /// @notice The first change of world A in the S-08 state sweep: slot 0 takes a fresh key, signed by slots 1 and 2.
    /// @dev A helper of its own: built inline, the nested request exceeds the stack of _crossWorldState.
    function _firstReplace(Acct memory a, uint256 p) internal pure returns (ConfigOp memory) {
        return _blockAt(a, _req(REPLACE, 1, 2, 0, _kindAt(p, 0), _tag("S08.first", a, p)), 0);
    }

    /// @notice One case of the copy-at-another-updateNonce sweep. Returns 1.
    function _crossWorldNonce(Fourth t, uint256 p) internal returns (uint256) {
        bytes32 seed = keccak256(abi.encode("S08.nonce", t));
        (WorldSwap.Session memory s, Acct memory a) = _bornInBoth(seed, t == Fourth.Add ? 3 : 4, p);
        ChangeRequest memory same = _reqWithKey(REPLACE, 0, 1, 1, a.kinds[1], a.sks[1], _tag("S08.same", a, p));
        same.newSalt = a.salt;
        ConfigOp memory idem = _blockAt(a, same, 0);
        assertEq(idem.next.c, a.c, "test: the change must keep the commitment");
        // World B: the same configuration again (slot 1 by its own key, the birth salt), updateNonce 0 -> 1.
        _worldApply(s, WORLD_B, a, idem);
        ChangeRequest memory q = _crossFourthReq(t, a, p);
        ConfigOp memory f1 = _blockAt(a, q, 0);
        // Steps 1-10 pass on B (same commitment, root and salt, updateNonce below its maximum); step 11: B verifies the
        // digest of updateNonce 2, the block signs updateNonce 1.
        _worldReject(s, WORLD_B, a.addr, _configCalldata(f1), errBadAuth());
        _worldApply(s, WORLD_A, a, f1);
        ConfigOp memory f2 = _blockAt(a, q, 1);
        // Steps 1-2 pass on A; step 3: A holds the configuration of f1, the opening commits the birth one.
        _worldReject(s, WORLD_A, a.addr, _configCalldata(f2), errBadConfig());
        _worldApply(s, WORLD_B, a, f2);
        return 1;
    }

    /// @notice The fourth-slot request of the S-08 sweeps: ADD on n = 3 signed by slots 0 and 2; REPLACE of slot 3 and
    /// REMOVE on n = 4 signed by slots 0 and 3.
    function _crossFourthReq(Fourth t, Acct memory a, uint256 p) internal pure returns (ChangeRequest memory) {
        uint8 op = t == Fourth.Add ? ADD : (t == Fourth.Remove ? REMOVE : REPLACE);
        return _req(op, 0, a.n - 1, SLOT3, _kindAt(p, 1), _tag("S08.fourth", a, uint256(t)));
    }

    /// @notice One case of the op 4 S-08 sweep. Returns 1.
    function _crossWorldReserve(uint256 p) internal returns (uint256) {
        (WorldSwap.Session memory s, Acct memory a) = _bornInBoth(keccak256("S08.reserve"), p % 2 == 0 ? 3 : 4, p);
        (ReserveOp memory r1, ReserveOp memory r2) = _reserveChain(a, p);
        _worldApplyReserve(s, WORLD_A, a.addr, r1);
        _worldApplyReserve(s, WORLD_A, a.addr, r2);
        // Steps 1-2 pass on B; step 3: the opening of r2 commits the root of r1 (X), B holds the birth commitment.
        _worldReject(s, WORLD_B, a.addr, ReserveOps.encode(r2), errBadConfig());
        _worldApplyReserve(s, WORLD_B, a.addr, r1);
        // Step 3: r1 opens the root-zero configuration that B left.
        _worldReject(s, WORLD_B, a.addr, ReserveOps.encode(r1), errBadConfig());
        _worldApplyReserve(s, WORLD_B, a.addr, r2);
        AccountSnap memory onB = _snap(a.addr);
        assertEq(onB.pqRoot, r2.newRoot, "S-08: root after the two blocks");
        // Step 3 on A and on B: both blocks open configurations neither copy holds any more.
        _worldReject(s, WORLD_B, a.addr, ReserveOps.encode(r2), errBadConfig());
        _worldReject(s, WORLD_A, a.addr, ReserveOps.encode(r1), errBadConfig());
        _worldReject(s, WORLD_A, a.addr, ReserveOps.encode(r2), errBadConfig());
        assertEq(_state(a.addr), onB.state, "S-08: the two copies hold different state words");
        assertEq(_pqRootStored(a.addr), onB.pqRoot, "S-08: the two copies hold different PQ roots");
        return 1;
    }

    /// @notice Two op 4 blocks on the born account `a` (root zero): r1 adds one fingerprint at position p % 4, signed
    /// by slots 0 and 1; r2, on the result of r1, adds one at (p + 1) % 4, signed by slots 1 and 2.
    function _reserveChain(Acct memory a, uint256 p) internal pure returns (ReserveOp memory r1, ReserveOp memory r2) {
        bytes32 tag = _tag("S08.reserve", a, p);
        ReserveRequest memory q;
        q.i0 = 0;
        q.i1 = 1;
        q.pks[p % 4] = ReserveRef.slhPk(tag, p % 4);
        q.newKeyIds[p % 4] = ReserveRef.keyIdOf(q.pks[p % 4]);
        q.newSalt = keccak256(abi.encode(tag, 1));
        r1 = ReserveOps.build(a, q);
        assertTrue(ReserveRef.addOnlyVerdict(r1.oldKeyIds, r1.newKeyIds) == ReserveVerdict.Accepted, "test: r1");
        ReserveRequest memory q2;
        q2.i0 = 1;
        q2.i1 = 2;
        q2.newKeyIds[p % 4] = r1.newKeyIds[p % 4];
        q2.pks[(p + 1) % 4] = ReserveRef.slhPk(tag, (p + 1) % 4);
        q2.newKeyIds[(p + 1) % 4] = ReserveRef.keyIdOf(q2.pks[(p + 1) % 4]);
        q2.newSalt = keccak256(abi.encode(tag, 2));
        q2.currentUpdateNonce = 1;
        r2 = ReserveOps.build(r1.next, q2);
        assertTrue(ReserveRef.addOnlyVerdict(r2.oldKeyIds, r2.newKeyIds) == ReserveVerdict.Accepted, "test: r2");
    }

    // ================================================================================== world actions

    /// @notice A new session over the birth domain of one account with `n` slots of kind pattern `p` (salt 0, PQ
    /// vector zero, counters zero), born in both worlds by its journaled birth. The model of the account has the same
    /// c and address as the birth.
    function _bornInBoth(bytes32 tag, uint8 n, uint256 p) internal returns (WorldSwap.Session memory s, Acct memory a) {
        _installWorldChain();
        AccountSpec memory spec = CurveModel.defaultSpec(keccak256(abi.encode(SEED, tag, n, p)), n, _kinds(p));
        spec.pqEpoch = 0;
        spec.keyIds[0] = 0;
        spec.keyIds[1] = 0;
        spec.salt = 0;
        a = CurveModel.build(spec, IMPL);
        WorldBirth.Birth memory birth = WorldBirth.fromCurveKeys(n, spec.kinds, spec.sks);
        assertEq(birth.account, a.addr, "test: the birth is not the account of the model");
        assertEq(birth.c, a.c, "test: the birth commits another configuration");
        address[] memory accounts = new address[](1);
        accounts[0] = a.addr;
        s = WorldSwap.begin(
            WorldBirth.context(CHAIN_A, BLOCK_A, uint64(FIXTURE_TIMESTAMP)),
            WorldBirth.context(CHAIN_B, BLOCK_B, uint64(FIXTURE_TIMESTAMP)),
            WorldBirth.birthDomain(accounts, PRESENTER)
        );
        WorldBirth.applyBirthInBoth(s, birth, PRESENTER, PRESENTER);
        for (uint8 w = 0; w < 2; w++) {
            WorldSwap.activate(s, w);
            assertEq(_state(a.addr), CurveRef.anchoredState(0, 0, a.c), "S-08: born state word");
            assertEq(_pqRootStored(a.addr), bytes32(0), "S-08: born PQ root");
        }
    }

    /// @notice GlauxEntry, the EntryPoint fixtures that WorldSwap.begin requires and the binding SLH verifier double
    /// (a declared test double, see InitReserveFixture.sol), in the base of the next session.
    function _installWorldChain() internal {
        WorldBirth.installChain();
        if (WorldBirth.ENTRY.code.length == 0) {
            deployCodeTo(WorldBirth.ENTRY_ARTIFACT, abi.encode(WorldBirth.IMPL), WorldBirth.ENTRY);
        }
        vm.etch(SLH_VERIFIER, type(BindingSlhVerifierDouble).runtimeCode);
    }

    /// @notice Journals the change `op` of model `a` in `world`, with the oracle success, empty returndata and exactly
    /// its KeyChanged; checks the state word (updateNonce + 1, the new commitment) and the unchanged PQ root.
    function _worldApply(WorldSwap.Session memory s, uint8 world, Acct memory a, ConfigOp memory op)
        internal
        returns (Acct memory)
    {
        _load(s, world);
        uint256 st = _state(a.addr);
        bytes32 root = _pqRootStored(a.addr);
        bool emitsDiscover = op.u.op == GlauxEncoder.REPLACE || op.u.op == GlauxEncoder.ADD;
        VmSafe.Log[] memory events = new VmSafe.Log[](emitsDiscover ? 2 : 1);
        bytes memory data = abi.encode(op.updateNonce, op.u.op, op.u.index, op.subject, op.u.newSalt);
        events[0] = _accountLog(a.addr, KeyChanged.selector, data);
        if (emitsDiscover) {
            bytes32[] memory dt = new bytes32[](2);
            dt[0] = keccak256("Discover(bytes32)");
            dt[1] = op.subject;
            events[1] = VmSafe.Log(dt, "", a.addr);
        }
        _journal(s, world, a.addr, _configCalldata(op), true, "", events);
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(st, op.next.c), "S-08: state word after the change");
        assertEq(_pqRootStored(a.addr), root, "S-08: a curve change moved PQ_ROOT_SLOT");
        return op.next;
    }

    /// @notice Journals the op 4 block `r` in `world`: success, empty returndata, PqChanged(newEpoch, W) then
    /// KeyChanged(updateNonce, 4, 0, newRoot, newSalt); the state word and PQ_ROOT_SLOT of step 14.
    function _worldApplyReserve(WorldSwap.Session memory s, uint8 world, address account, ReserveOp memory r) internal {
        _load(s, world);
        uint256 st = _state(account);
        VmSafe.Log[] memory events = new VmSafe.Log[](2);
        events[0] = _accountLog(account, PqChanged.selector, abi.encode(r.newEpoch, r.newKeyIds));
        bytes memory data = abi.encode(r.updateNonce, ReserveRef.INIT_RESERVE, uint8(0), r.newRoot, r.u.newSalt);
        events[1] = _accountLog(account, KeyChanged.selector, data);
        _journal(s, world, account, ReserveOps.encode(r), true, "", events);
        assertEq(_state(account), CurveRef.stateAfterConfig(st, r.next.c), "S-08: state word after op 4");
        assertEq(_pqRootStored(account), r.newRoot, "S-08: PQ root after op 4");
    }

    /// @notice Journals `data` to `account` in `world` with the oracle of a revert with exactly `err` and no event.
    /// The copy keeps its state word, PQ root, balance and code; the call kept no storage write and made no
    /// operational call. The domain of the session refuses any mutation outside the account and the birth
    /// fixtures, so no other address can move.
    function _worldReject(WorldSwap.Session memory s, uint8 world, address account, bytes memory data, bytes memory err)
        internal
    {
        _load(s, world);
        AccountSnap memory pre = _snap(account);
        WorldActionRunner.Outcome memory o = _journal(s, world, account, data, false, err, new VmSafe.Log[](0));
        _assertNoCommittedWrite(account, PRESENTER, o.accesses);
        _assertUnchanged(account, pre);
    }

    /// @notice One ACTION_CALL from PRESENTER with value 0 under the initial context of `world`, journaled with the
    /// given oracle (WorldSwap reverts with the exact cause when the outcome differs).
    function _journal(
        WorldSwap.Session memory s,
        uint8 world,
        address to,
        bytes memory data,
        bool success,
        bytes memory ret,
        VmSafe.Log[] memory events
    ) internal returns (WorldActionRunner.Outcome memory o) {
        WorldActionRunner.Context memory ctx = abi.decode(abi.encode(s.initial[world]), (WorldActionRunner.Context));
        WorldActionRunner.Action memory x = WorldBirth.callAction(ctx, PRESENTER, PRESENTER, to, 0, data);
        WorldBirth.expectOutcome(x, success, ret, events);
        uint256 before = s.journals[world].length;
        o = WorldSwap.applyAction(s, world, x);
        assertEq(s.journals[world].length, before + 1, "S-08: the action was not journaled");
        assertEq(o.success, success, "S-08: outcome status");
        assertEq(o.returndata, ret, "S-08: outcome data");
    }

    /// @notice A log of `account` with the single topic `topic` and `data`.
    function _accountLog(address account, bytes32 topic, bytes memory data)
        internal
        pure
        returns (VmSafe.Log memory l)
    {
        bytes32[] memory topics = new bytes32[](1);
        topics[0] = topic;
        l = VmSafe.Log(topics, data, account);
    }

    /// @notice Loads `world` unless it is the loaded one: after applyAction the EVM already holds that world with
    /// its last action, so a second replay would only repeat it.
    function _load(WorldSwap.Session memory s, uint8 world) internal {
        if (s.active != world) WorldSwap.activate(s, world);
    }

    /// @notice The free memory pointer before a two-world case; the case leaves nothing in memory that outlives it.
    function _worldMemMark() internal pure returns (uint256 m) {
        assembly ("memory-safe") {
            m := mload(0x40)
        }
    }

    /// @notice Releases the memory of a finished two-world case (sessions, journals and recorded diffs).
    function _worldMemRelease(uint256 m) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, m)
        }
    }

    // ================================================================================== S-09 drivers

    function _sweepRejection(Rejection s) internal returns (uint256 total) {
        for (uint256 v = 0; v < VARIANTS; v++) {
            for (uint256 p = 0; p < ROTATIONS; p++) {
                total += _rejectionOnAccount(s, Variant(v), p);
            }
        }
    }

    function _rejectionOnAccount(Rejection s, Variant v, uint256 p) internal returns (uint256 total) {
        Acct memory a = _acct(keccak256(abi.encode("S09", s, v)), _n(v), p);
        AccountSnap memory start = _snap(a.addr);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                uint256 id = vm.snapshotState();
                ChangeRequest memory q = _variantReq(a, v, i0, i1, p, "S09");
                if (_rejection(s, a, q)) total++;
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
            }
        }
        _assertUnchanged(a.addr, start);
    }

    function _rejection(Rejection s, Acct memory a, ChangeRequest memory q) internal returns (bool) {
        ConfigOp memory op = _blockOf(a, q);
        bytes memory data = _configCalldata(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        if (s == Rejection.HdrBit) {
            // Steps 1-2 pass; step 3: hdr bit 5 set.
            _reject(a.addr, CurveOps.xorByte(data, l.opening.hdrAt, HDR_RESERVED_BIT5), errBadEncoding());
        } else if (s == Rejection.Commitment) {
            // Steps 1-2 pass; step 3: one bit of X changed, the opening commits another c.
            _reject(a.addr, CurveOps.xorByte(data, l.opening.xAt, LOW_BIT), errBadConfig());
        } else if (s == Rejection.Op) {
            // Step 3 passes; step 4: op 0 is outside {1, 2, 3, 4}.
            _reject(a.addr, GlauxEncoder.withByte(data, l.opAt, 0), errBadEncoding());
        } else if (s == Rejection.OldSalt) {
            // Steps 1-4 pass; step 5: keccak256(0x11 || pqRoot || oldSalt) is not the opening's X.
            _reject(a.addr, CurveOps.xorByte(data, l.oldSaltAt, LOW_BIT), errBadConfig());
        } else if (s == Rejection.PqRoot) {
            _setPqRoot(a.addr, FOREIGN_ROOT);
            // Steps 1-5 pass; step 6: the block's root is not the stored root.
            _reject(a.addr, data, errBadConfig());
        } else if (s == Rejection.Index) {
            // Steps 1-6 pass; step 7: REPLACE with index n, ADD or REMOVE with index 0.
            _reject(a.addr, GlauxEncoder.withByte(data, l.indexAt, q.op == REPLACE ? a.n : 0), errBadEncoding());
        } else if (s == Rejection.UpdateNonceMax) {
            _setUpdateNonce(a.addr, UPDATE_NONCE_LAST);
            // Steps 1-9 pass; step 10: updateNonce = 2^16 - 1, before the signatures.
            _reject(a.addr, data, errOverflow());
        } else if (s == Rejection.CurveSig) {
            // Steps 1-10 pass; step 11: one bit of r of sig0 changed.
            _reject(a.addr, CurveOps.xorByte(data, l.sig0.rAt, LOW_BIT), errBadAuth());
        } else if (s == Rejection.Trailing) {
            // Steps 1-12 pass with valid signatures; step 13: one byte after the block.
            _reject(a.addr, CurveOps.appendByte(data, 0), errBadEncoding());
        } else {
            if (q.op == REMOVE) return false;
            _rejectionInTail(s, a, q, op);
        }
        return true;
    }

    function _rejectionInTail(Rejection s, Acct memory a, ChangeRequest memory q, ConfigOp memory op) internal {
        if (s == Rejection.NewKind) {
            // Steps 1-8 pass; step 9: newKind 0 is outside {1, 2, 3, 4}.
            uint256 at = CurveOps.configLayout(op.u).newKindAt;
            _reject(a.addr, GlauxEncoder.withByte(_configCalldata(op), at, 0), errBadEncoding());
        } else if (s == Rejection.NullCandidate) {
            op.u.newKind = CurveSigner.KIND_SECP256K1_RAW;
            op.u.newKey = new bytes(SECP_KEY_LEN);
            op.u.newSig = CurveSigner.secpRawSig(q.newSk, op.digest);
            // Steps 1-8 pass and the tail parses; step 9: a secp256k1 candidate with address 0.
            _reject(a.addr, _configCalldata(op), errBadConfig());
        } else if (s == Rejection.DuplicateCandidate) {
            _rejectDuplicateOfKeptSlot(a, q);
        } else {
            // Steps 1-11 pass; step 12: one bit of r of the possession signature changed.
            uint256 at = CurveOps.configLayout(op.u).newSig.rAt;
            _reject(a.addr, CurveOps.xorByte(_configCalldata(op), at, LOW_BIT), errBadAuth());
        }
    }

    /// @notice The block of `q` with the candidate of a slot k the block keeps (k != index).
    function _rejectDuplicateOfKeptSlot(Acct memory a, ChangeRequest memory q) internal {
        uint8 k = q.index == 0 ? 1 : 0;
        bytes32 tag = _tag("S09 duplicate", a, k);
        ChangeRequest memory d = _reqWithKey(q.op, q.i0, q.i1, q.index, a.kinds[k], a.sks[k], tag);
        // Steps 1-8 pass; step 9: the candidate's slot hash equals the hash of slot k.
        _reject(a.addr, _configCalldata(_blockOf(a, d)), errDuplicate());
    }

    // ================================================================================ counter drivers

    function _lastUpdateNonce(Variant v, uint256 p) internal {
        bytes32 tag = keccak256(abi.encode("S21.last", v));
        Acct memory a = _acctWith(tag, _n(v), p, RootShape.Two, uint64(1000 + p), UPDATE_NONCE_LAST - 1);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                uint256 id = vm.snapshotState();
                ConfigOp memory op = _variantBlock(a, v, i0, i1, p, "S21.last");
                assertEq(uint256(op.updateNonce), UPDATE_NONCE_MAX, "test: the block signs the last updateNonce");
                Acct memory next = _apply(a, op, (i0 + i1) % 2 == 0 ? 0 : VALUE);
                _rejectOverflowEveryOp(next);
                _spendChecked(next, 0, 1, 1, 0);
                assertEq(uint256(_updateNonce(a.addr)), UPDATE_NONCE_MAX, "S-21: a spend moved updateNonce");
                assertTrue(vm.revertToStateAndDelete(id), "test: snapshot not restored");
            }
        }
    }

    function _rejectOverflowEveryOp(Acct memory a) internal {
        uint8 last = a.n - 1;
        _rejectOverflow(a, _blockOf(a, _req(REPLACE, 0, 1, last, a.kinds[0], _tag("overflow", a, 0))));
        if (a.n == 3) _rejectOverflow(a, _blockOf(a, _req(ADD, 1, 2, SLOT3, a.kinds[1], _tag("overflow", a, 1))));
        else _rejectOverflow(a, _blockOf(a, _req(REMOVE, 1, SLOT3, SLOT3, 0, _tag("overflow", a, 2))));
    }

    /// @notice `op` is built for updateNonce = 2^16 - 1, so its signed nonce wraps: the account must stop before it.
    function _rejectOverflow(Acct memory a, ConfigOp memory op) internal {
        // Steps 1-9 pass; step 10: updateNonce = 2^16 - 1 stops the change before any sum and any signature check.
        _reject(a.addr, _configCalldata(op), errOverflow());
        op.u.sig0 = _zeroed(op.u.sig0);
        op.u.sig1 = _zeroed(op.u.sig1);
        if (op.u.op != REMOVE) op.u.newSig = _zeroed(op.u.newSig);
        // Step 10 still comes first with no valid signature at all (steps 11 and 12 follow it).
        _reject(a.addr, _configCalldata(op), errOverflow());
    }

    function _atMax(Variant v, uint256 p) internal returns (uint256 total) {
        uint64 nonce = p % 2 == 0 ? uint64(0) : NONCE_LAST;
        bytes32 tag = keccak256(abi.encode("S21.max", v));
        Acct memory a = _acctWith(tag, _n(v), p, RootShape.Two, nonce, UPDATE_NONCE_LAST);
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                _rejectOverflow(a, _variantBlock(a, v, i0, i1, p, "S21.max"));
                total++;
            }
        }
    }

    function _changeAtSpendMax(Variant v, uint256 p) internal {
        Acct memory a = _acctWith(keccak256(abi.encode("I02.max", v)), _n(v), p, RootShape.Two, NONCE_LAST, 0);
        Acct memory next = _apply(a, _variantBlock(a, v, 0, 1, p, "I02.max"), p % 2 == 0 ? 0 : VALUE);
        SpendOp memory s = _spendOp(next, 0, 1, _rejectedCalls());
        // SPEND steps 1-6 pass on the new configuration; step 7: the spend nonce is still 2^40 - 1.
        _reject(next.addr, _spendCalldata(s), errOverflow());
    }

    // ============================================================================ applying and checking

    /// @notice Applies `op` on `a` with `value` and checks everything observable: KeyChanged exactly, the state word
    /// (nonce kept, updateNonce + 1, ANCHORED | ROTATED only, commitmentHigh of the new c), PQ_ROOT_SLOT unchanged,
    /// the value credited, and storage: the account writes STATE_SLOT only (its final value) and reads STATE_SLOT and
    /// PQ_ROOT_SLOT only; no other address has storage accessed.
    function _apply(Acct memory a, ConfigOp memory op, uint256 value) internal returns (Acct memory) {
        assertGt(uint256(op.next.n), 0, "test: the block breaks its index rule");
        AccountSnap memory pre = _snap(a.addr);
        _recordLogs();
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, value, _configCalldata(op));
        WriteTrace memory w = _whitelist(_stopAndNoteLogFrames(), a.addr, true, true);
        _expectKeyChanged(a.addr, op);
        assertEq(w.last, bytes32(CurveRef.stateAfterConfig(pre.state, op.next.c)), "I-07: last STATE_SLOT write");
        _assertConfigState(a.addr, pre.state, op.next.c);
        assertEq(_pqRootStored(a.addr), pre.pqRoot, "I-04: a curve change moved PQ_ROOT_SLOT");
        assertEq(a.addr.balance, pre.balance + value, "callvalue not credited");
        return op.next;
    }

    function _assertConfigState(address account, uint256 before, bytes32 cNext) internal view {
        uint256 st = _state(account);
        assertEq(st, CurveRef.stateAfterConfig(before, cNext), "config: state word");
        assertEq(uint256(CurveRef.nonceOf(st)), uint256(CurveRef.nonceOf(before)), "I-02: a change moved the nonce");
        assertEq(
            uint256(CurveRef.updateNonceOf(st)),
            uint256(CurveRef.updateNonceOf(before)) + 1,
            "config: updateNonce is not + 1"
        );
        assertEq(CurveRef.flagsOf(st), ANCHORED | ROTATED, "I-05, N8-1: flags after a change");
        assertEq(CurveRef.commitmentHighOf(st), uint256(cNext) >> 64, "I-08: commitmentHigh is not the new c");
    }

    /// @notice A spend by slots i0 < i1 of `a` paying `calls` times PAY to SINK, with `value`. Checks Executed
    /// exactly, the state word st + 1 with LOCK set by the first write (when calls run) and cleared by the last, the
    /// PQ root, both balances, and storage: the account reads and writes STATE_SLOT only; no other storage is touched.
    function _spendChecked(Acct memory a, uint8 i0, uint8 i1, uint256 calls, uint256 value) internal {
        SpendOp memory op = _spendOp(a, i0, i1, _pay(calls));
        AccountSnap memory pre = _snap(a.addr);
        uint256 sinkBefore = SINK.balance;
        _recordLogs();
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, value, _spendCalldata(op));
        WriteTrace memory w = _whitelist(_stopAndNoteLogFrames(), a.addr, false, true);
        _expectExecuted(a.addr, op.digest);
        uint256 expected = CurveRef.stateAfterSpend(pre.state);
        if (calls > 0) assertEq(w.first, bytes32(expected | LOCK), "SPEND 10: the calls ran without LOCK");
        assertEq(w.last, bytes32(expected), "I-05: the last write keeps LOCK");
        assertEq(_state(a.addr), expected, "spend: state word");
        assertEq(CurveRef.flagsOf(expected), ANCHORED | ROTATED, "I-05: flags after a spend");
        assertEq(_pqRootStored(a.addr), pre.pqRoot, "I-04: a spend moved PQ_ROOT_SLOT");
        assertEq(a.addr.balance, pre.balance + value - calls * PAY, "spend: account balance");
        assertEq(SINK.balance, sinkBefore + calls * PAY, "spend: recipient balance");
    }

    function _spendEveryPair(Acct memory a) internal {
        for (uint8 i1 = 1; i1 < a.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                _spendChecked(a, i0, i1, 1, 0);
            }
        }
    }

    function _rejectEveryOldPair(Acct memory old) internal {
        for (uint8 i1 = 1; i1 < old.n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                _rejectOldSpend(old, i0, i1);
            }
        }
    }

    function _rejectOldSpend(Acct memory old, uint8 i0, uint8 i1) internal {
        SpendOp memory s =
            CurveOps.spend(old, i0, i1, DEFAULT_VALID_UNTIL, _rejectedCalls(), _nonce(old.addr), block.chainid);
        // SPEND steps 1-3 pass; step 4: the opening commits a configuration the account no longer holds.
        _reject(old.addr, _spendCalldata(s), errBadConfig());
    }

    /// @notice After `applied` moved the account away from `old`: the same block again and a spend of `old` fail.
    function _assertOldConfigRejected(Acct memory old, ConfigOp memory applied) internal {
        // CONFIG steps 1-2 pass; step 3: the opening commits the replaced configuration.
        _reject(old.addr, _configCalldata(applied), errBadConfig());
        _rejectOldSpend(old, applied.u.opening.i0, applied.u.opening.i1);
    }

    /// @notice The call must revert with exactly `err`, with callvalue 0 and VALUE, and leave the account's state word
    /// (STATE_SLOT), PQ_ROOT_SLOT, balance and code unchanged, with no committed storage write anywhere, and the token
    /// balances, allowance and recipient ETH as before.
    function _reject(address account, bytes memory data, bytes memory err) internal {
        _rejectWith(account, 0, data, err);
        _rejectWith(account, VALUE, data, err);
    }

    /// @dev No log assertion here: the recorder keeps the logs of reverted frames, and an account may emit KeyChanged
    /// before a later check (step 13) reverts the whole call. The exact revert data, the unchanged slots and balances
    /// and the absence of committed writes are what a rejection leaves.
    /// The memory of the call (the recorded diff carries the calldata of every frame, the jump to R and the bodies
    /// sent to C included) is released after the checks: nothing allocated here outlives them. Without the release
    /// the memory of the test frame grows with every rejection (measured per `_cardinality(4, 0)`: 2.8 MB on the
    /// single-runtime account, 4.0 MB with GlauxCold and GlauxChecks), and test_CONFIG_7_..._S06 and
    /// test_CONFIG_10_..._S21 need 1,207M and 1,139M gas, over the 2^30 of a forge 1.7.1 test frame (MemoryOOG);
    /// with it, 223M and 379M.
    function _rejectWith(address account, uint256 value, bytes memory data, bytes memory err) internal {
        uint256 mark = _transitionsMemMark();
        AccountSnap memory before = _snap(account);
        ExternalSnap memory ext = _external(account);
        vm.startStateDiffRecording();
        Expect.expectRevertExact(account, value, data, err);
        _assertNoCommittedWrite(account, address(this), vm.stopAndReturnStateDiff());
        _assertUnchanged(account, before);
        _assertExternalUnchanged(account, ext);
        _transitionsMemRelease(mark);
    }

    /// @notice The gas the test used since `start`, logged and held under 95 % of the 2^30 of a test frame (see
    /// `_rejectWith` for the measures).
    function _gasMargin(string memory label, uint256 start) internal {
        uint256 used = start - gasleft();
        emit log(GasMargin.describe(label, used));
        GasMargin.check(label, used);
    }

    function _transitionsMemMark() internal pure returns (uint256 m) {
        assembly ("memory-safe") {
            m := mload(0x40)
        }
    }

    function _transitionsMemRelease(uint256 m) internal pure {
        assembly {
            mstore(0x40, m)
        }
    }

    // ============================================================================== external state (C.4)

    function _external(address account) internal view returns (ExternalSnap memory s) {
        ITransitionsToken t = ITransitionsToken(TOKEN);
        s.tokenBalance = t.balanceOf(account);
        s.sinkTokens = t.balanceOf(SINK);
        s.allowance = t.allowance(account, SPENDER);
        s.sinkBalance = SINK.balance;
    }

    /// @notice S-09, S-21, G-SEQ: a rejection moved no token, no allowance and no recipient ETH.
    function _assertExternalUnchanged(address account, ExternalSnap memory s) internal view {
        ExternalSnap memory post = _external(account);
        assertEq(post.tokenBalance, s.tokenBalance, "C.4: a rejection moved the account's tokens");
        assertEq(post.sinkTokens, s.sinkTokens, "C.4: a rejection moved the recipient's tokens");
        assertEq(post.allowance, s.allowance, "C.4: a rejection changed the allowance");
        assertEq(post.sinkBalance, s.sinkBalance, "C.4: a rejection moved the recipient's ETH");
    }

    /// @notice The batch of a token spend: approve SPENDER for `allowance`, transfer TOKEN_PAY tokens and pay PAY ETH
    /// to SINK.
    function _tokenCalls(uint256 allowance) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](3);
        cs[0] = ECall(TOKEN, 0, 1_000_000, abi.encodeCall(ITransitionsToken.approve, (SPENDER, allowance)));
        cs[1] = ECall(TOKEN, 0, 1_000_000, abi.encodeCall(ITransitionsToken.transfer, (SINK, TOKEN_PAY)));
        cs[2] = ECall(SINK, PAY, 1_000_000, "");
    }

    /// @notice The token batch of a spend that must be rejected: if the account ran it, the comparison after the
    /// rejection would see the rogue allowance, the tokens and the ETH move.
    function _rejectedCalls() internal pure returns (ECall[] memory) {
        return _tokenCalls(ROGUE_ALLOWANCE);
    }

    /// @notice A spend by slots i0 < i1 of `a` with the token batch. Checks Executed exactly, the state word st + 1
    /// with LOCK set by the first write and cleared by the last, the account's storage (STATE_SLOT only), the PQ root,
    /// the ETH balances, and the token effects: TOKEN_PAY moved to SINK and the allowance set.
    function _spendTokens(Acct memory a, uint8 i0, uint8 i1) internal {
        uint256 allowance = TOKEN_ALLOWANCE + uint256(_nonce(a.addr)) + 1;
        SpendOp memory op = _spendOp(a, i0, i1, _tokenCalls(allowance));
        AccountSnap memory pre = _snap(a.addr);
        ExternalSnap memory ext = _external(a.addr);
        _recordLogs();
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, 0, _spendCalldata(op));
        // The token writes its own storage; only the account's accesses are held to the whitelist.
        WriteTrace memory w = _whitelist(_stopAndNoteLogFrames(), a.addr, false, false);
        _expectExecuted(a.addr, op.digest);
        uint256 expected = CurveRef.stateAfterSpend(pre.state);
        assertEq(w.first, bytes32(expected | LOCK), "SPEND 10: the token calls ran without LOCK");
        assertEq(w.last, bytes32(expected), "I-05: the last write keeps LOCK");
        assertEq(_state(a.addr), expected, "token spend: state word");
        assertEq(_pqRootStored(a.addr), pre.pqRoot, "I-04: a spend moved PQ_ROOT_SLOT");
        assertEq(a.addr.balance, pre.balance - PAY, "token spend: account balance");
        ExternalSnap memory post = _external(a.addr);
        assertEq(post.tokenBalance, ext.tokenBalance - TOKEN_PAY, "token spend: account tokens");
        assertEq(post.sinkTokens, ext.sinkTokens + TOKEN_PAY, "token spend: recipient tokens");
        assertEq(post.allowance, allowance, "token spend: allowance");
        assertEq(post.sinkBalance, ext.sinkBalance + PAY, "token spend: recipient ETH");
    }

    // ============================================================================== storage whitelists

    /// @notice I-07, N8-3: committed accesses of one successful operation. The account writes STATE_SLOT only and reads
    /// STATE_SLOT (and PQ_ROOT_SLOT when `rootReadable`) only; with `strict` no other address has storage accessed.
    /// Reverted accesses left no effect and are skipped. Returns the account's committed STATE_SLOT writes.
    function _whitelist(VmSafe.AccountAccess[] memory diff, address account, bool rootReadable, bool strict)
        internal
        pure
        returns (WriteTrace memory w)
    {
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                _checkAccess(sa[j], account, rootReadable, strict, w);
            }
        }
        assertGt(w.writes, 0, "I-07: no STATE_SLOT write");
    }

    function _checkAccess(
        VmSafe.StorageAccess memory s,
        address account,
        bool rootReadable,
        bool strict,
        WriteTrace memory w
    ) internal pure {
        if (s.reverted) return;
        if (s.account != account) {
            assertFalse(strict, "I-07: storage of another address accessed");
            return;
        }
        if (s.isWrite) {
            assertEq(s.slot, bytes32(STATE_SLOT), "I-07: account write outside STATE_SLOT");
            if (w.writes == 0) w.first = s.newValue;
            w.last = s.newValue;
            w.writes++;
            return;
        }
        bool allowed = s.slot == bytes32(STATE_SLOT) || (rootReadable && s.slot == bytes32(PQ_ROOT_SLOT));
        assertTrue(allowed, "N8-3: account read outside the slots of the operation");
    }

    /// @notice No operational call by the account and no CALLCODE. The clone's delegation targets IMPL with the
    /// expected clone caller; the core delegations and the calls of R and C have the shape of `CoreFrames.check`.
    /// From the account frame, precompiles 0x01-0x11, 0x100 and P256_SOFT may use CALL or STATICCALL; SLH_VERIFIER
    /// is reached by C only (spec §5.1, line 1360).
    function _assertNoCommittedWrite(address account, address caller, VmSafe.AccountAccess[] memory diff)
        internal
        view
    {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(diff, account);
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory x = diff[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected: CALLCODE");
            // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
            // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422). Every other one is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, diff, i)) {
                assertEq(x.account, IMPL, "rejected: unexpected delegation");
                assertEq(x.accessor, caller, "rejected: delegate caller");
                delegates++;
            }
            if (x.accessor == account && CoreFrames.byAccountFrame(core, i)) {
                uint160 target = uint160(x.account);
                if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                    bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                    assertTrue(verifier, "rejected: STATICCALL outside verifiers and precompiles");
                } else if (x.kind == VmSafe.AccountAccessKind.Call) {
                    bool backend = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                    assertTrue(backend, "rejected: operational CALL");
                }
            }
            VmSafe.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].isWrite) assertTrue(sa[j].reverted, "S-09: a rejected operation kept a storage write");
            }
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263). SLH_VERIFIER is reached by C only (line 1360).
        if ((_state(account) & UPGRADED) != 0) {
            for (uint256 i = 0; i < diff.length; i++) {
                assertTrue(diff[i].account != CoreFrames.COLD, "upgraded config reached cold");
                assertTrue(diff[i].account != CoreFrames.CHECKS, "upgraded config reached checks");
            }
        } else {
            CoreFrames.checkOperation(diff, core);
        }
        assertEq(delegates, 1, "rejected: delegate count");
    }

    // ===================================================================================== builders

    function _acct(bytes32 tag, uint8 n, uint256 pattern) internal returns (Acct memory) {
        return _acctWith(tag, n, pattern, RootShape.Two, 0, 0);
    }

    /// @notice A new funded account with `n` slots of kind pattern `pattern`, PQ root shape `root` and the declared
    /// counters `nonce` and `updateNonce`. It holds ETH, TOKEN_FUNDS tokens and an allowance of TOKEN_ALLOWANCE to
    /// SPENDER.
    function _acctWith(bytes32 tag, uint8 n, uint256 pattern, RootShape root, uint64 nonce, uint16 updateNonce)
        internal
        returns (Acct memory a)
    {
        bytes32 seed = keccak256(abi.encode(SEED, tag, n, pattern, root, nonce, updateNonce));
        AccountSpec memory s = CurveModel.defaultSpec(seed, n, _kinds(pattern));
        if (root == RootShape.None) {
            s.pqEpoch = 0;
            s.keyIds[0] = 0;
            s.keyIds[1] = 0;
        } else if (root == RootShape.Four) {
            s.pqEpoch = 2;
            s.keyIds[2] = keccak256(abi.encode(seed, "key id 2"));
            s.keyIds[3] = keccak256(abi.encode(seed, "key id 3"));
        }
        s.nonce = nonce;
        s.updateNonce = updateNonce;
        a = _createAccount(s);
        vm.deal(a.addr, ACCOUNT_FUNDS);
        ITransitionsToken(TOKEN).fixtureSetBalance(a.addr, TOKEN_FUNDS);
        ITransitionsToken(TOKEN).fixtureSetAllowance(a.addr, SPENDER, TOKEN_ALLOWANCE);
    }

    function _req(uint8 op, uint8 i0, uint8 i1, uint8 index, uint8 newKind, bytes32 tag)
        internal
        pure
        returns (ChangeRequest memory)
    {
        return _reqWithKey(op, i0, i1, index, newKind, _freshSk(tag), tag);
    }

    /// @notice A request with candidate `newSk` of `newKind` (ignored for REMOVE) and a new salt derived from `tag`.
    function _reqWithKey(uint8 op, uint8 i0, uint8 i1, uint8 index, uint8 newKind, uint256 newSk, bytes32 tag)
        internal
        pure
        returns (ChangeRequest memory q)
    {
        q = CurveOps.request(op, i0, i1, index);
        if (op != REMOVE) {
            q.newKind = newKind;
            q.newSk = newSk;
        }
        q.newSalt = _freshSalt(tag);
    }

    /// @notice The block of `q` on `a`, signed for the updateNonce the account holds.
    function _blockOf(Acct memory a, ChangeRequest memory q) internal view returns (ConfigOp memory) {
        return _blockAt(a, q, _updateNonce(a.addr));
    }

    /// @notice The block of `q` on model `a`, signed for `current` + 1.
    function _blockAt(Acct memory a, ChangeRequest memory q, uint16 current) internal pure returns (ConfigOp memory) {
        q.currentUpdateNonce = current;
        return CurveOps.change(a, q);
    }

    function _variantReq(Acct memory a, Variant v, uint8 i0, uint8 i1, uint256 p, string memory what)
        internal
        pure
        returns (ChangeRequest memory)
    {
        uint256 pair = _pairIndex(i0, i1);
        bytes32 tag = _tag(what, a, pair);
        uint8 kind = _kindAt(p, pair);
        return _req(_opOf(v), i0, i1, _indexFor(v, i0, i1), kind, tag);
    }

    function _variantBlock(Acct memory a, Variant v, uint8 i0, uint8 i1, uint256 p, string memory what)
        internal
        view
        returns (ConfigOp memory)
    {
        return _blockOf(a, _variantReq(a, v, i0, i1, p, what));
    }

    function _pay(uint256 count) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](count);
        for (uint256 i = 0; i < count; i++) {
            cs[i] = ECall(SINK, PAY, 1_000_000, abi.encodePacked(uint8(i)));
        }
    }

    /// @notice A copy of `s` with r = s = 0 (kind 2 keeps its authenticatorData and fields, so the length is kept).
    function _zeroed(ESig memory s) internal pure returns (ESig memory z) {
        z.kind = s.kind;
        z.authenticatorData = bytes.concat(s.authenticatorData);
        z.fields = bytes.concat(s.fields);
    }

    // ===================================================================================== small rules

    function _n(Variant v) internal pure returns (uint8) {
        return v == Variant.ReplaceN4 || v == Variant.RemoveN4 ? 4 : 3;
    }

    function _opOf(Variant v) internal pure returns (uint8) {
        if (v == Variant.AddN3) return ADD;
        if (v == Variant.RemoveN4) return REMOVE;
        return REPLACE;
    }

    /// @notice REPLACE moves its index with the pair; ADD and REMOVE use index 3.
    function _indexFor(Variant v, uint8 i0, uint8 i1) internal pure returns (uint8) {
        if (_opOf(v) != REPLACE) return SLOT3;
        return uint8((uint256(i0) + i1) % _n(v));
    }

    /// @notice Kinds of `pattern`: patterns 0-3 rotate kinds 1-4 over the slots, patterns 4-7 repeat one kind.
    function _kinds(uint256 pattern) internal pure returns (uint8[4] memory k) {
        for (uint256 j = 0; j < 4; j++) {
            k[j] = pattern < ROTATIONS ? uint8((j + pattern) % KINDS + 1) : uint8(pattern - ROTATIONS + 1);
        }
    }

    function _kindAt(uint256 p, uint256 k) internal pure returns (uint8) {
        return uint8((p + k) % KINDS) + 1;
    }

    /// @notice The kind of the same curve: 1 <-> 2 (P-256), 3 <-> 4 (secp256k1).
    function _sibling(uint8 kind) internal pure returns (uint8) {
        return kind % 2 == 1 ? kind + 1 : kind - 1;
    }

    /// @notice Position of pair (i0, i1) in the order (0,1), (0,2), (1,2), (0,3), (1,3), (2,3).
    function _pairIndex(uint8 i0, uint8 i1) internal pure returns (uint256) {
        return uint256(i1) * (i1 - 1) / 2 + i0;
    }

    /// @notice The signer pair of a spend through the changed slot (for REMOVE, the last slot left).
    function _pairThrough(ConfigOp memory op, Acct memory next) internal pure returns (uint8, uint8) {
        if (op.u.op == REMOVE) return (0, next.n - 1);
        if (op.u.index == 0) return (0, 1);
        return (0, op.u.index);
    }

    /// @notice The first slot below `n` that is not a signer.
    function _opaqueSlot(uint8 n, uint8 i0, uint8 i1) internal pure returns (uint8 j) {
        while (j == i0 || j == i1) j++;
        require(j < n, "test: no opaque slot");
    }

    /// @notice Index bytes 0-4 and 255.
    function _indexProbe(uint256 k) internal pure returns (uint8) {
        return k < INDEX_PROBES - 1 ? uint8(k) : type(uint8).max;
    }

    function _tag(string memory what, Acct memory a, uint256 x) internal pure returns (bytes32) {
        return keccak256(abi.encode(SEED, what, a.c, x));
    }

    function _freshSk(bytes32 tag) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode(tag, "candidate")), 0);
    }

    function _freshSalt(bytes32 tag) internal pure returns (bytes32) {
        return keccak256(abi.encode(tag, "new salt"));
    }
}
