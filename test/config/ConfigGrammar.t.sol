// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, configVoteBody} from "../lib/Vote.sol";
import {GasMargin} from "../lib/GasMargin.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {
    AccountSpec,
    Acct,
    ConfigOp,
    ConfigLayout,
    OpeningLayout,
    SigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveFixture
} from "../spend/CurveFixture.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {EOpening, ESig, EUpdate, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveLayout,
    ReserveRef,
    ReserveOps,
    BindingSlhVerifierDouble
} from "./InitReserveFixture.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {
    STATE_SLOT as CONFIG_STATE_SLOT,
    PQ_ROOT_SLOT as CONFIG_PQ_ROOT_SLOT,
    UPDATE_NONCE_MAX,
    SLH_SIG_LEN,
    PQ_OPENING_LEN,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// Every domain below holds REPLACE, ADD, REMOVE and INIT_RESERVE (op 4) blocks, except where a check is about a
// field that only some operations carry: step 9 (candidate) runs for REPLACE and ADD only, step 8 (PqOpeningOld,
// newKeyIds and the add-only rules), step 10b (ReserveProofs) and step 12b (the proofs) for op 4 only. The order of
// CONFIG is 1, 2, 3, 4, 5, 6, 7, then 8 (op 4) or 9 (REPLACE, ADD), 10, 10b, 11, 12, 12b, 13, 14.
// Op 4 blocks use the provisional proof layout and the binding verifier double of InitReserveFixture.sol (only
// m = 0 at birth is in scope; the vector may already hold one fingerprint from an earlier op 4). Accounts for op 4 hold
// m(V) < 2: no fingerprint (epoch 0) or one fingerprint (epoch >= 1); a block adds one or two fingerprints in the
// sweeps and every non-empty set in the mask control.
// Rejections assert the exact revert data and an unchanged account; they assert no log, because the log recorder
// keeps the logs of reverted frames.

/// @notice Grammar of SEL_CONFIG on REPLACE, ADD, REMOVE and INIT_RESERVE blocks: truncation, one trailing
/// byte ( and the per-operation end-of-calldata rule), the op and index domains, permuted fields,
/// and one mutation per field of every valid block. Every negative starts from a valid block, changes one field (or,
/// where a test says so, two fields whose order the test proves) and asserts the exact revert data of the CONFIG
/// step it reaches.
/// @dev The domain is every kind at every slot position (four rotations of kinds 1-4 and four single-kind accounts),
/// every signing pair i0 < i1, n = 3 and n = 4, with and without a PQ reserve where the root matters, and callvalue 0
/// and > 0. The pre-state is the injected ANCHORED | ROTATED state of CurveFixture.
contract ConfigGrammarTest is CurveFixture {
    uint8 internal constant REPLACE = GlauxEncoder.REPLACE;
    uint8 internal constant ADD = GlauxEncoder.ADD;
    uint8 internal constant REMOVE = GlauxEncoder.REMOVE;
    uint8 internal constant INIT_RESERVE = GlauxEncoder.INIT_RESERVE;

    /// @dev Regions of `_checkPrefixes`, by the CONFIG step that rejects a cut inside them.
    uint8 internal constant REGION_HEAD = 3;
    uint8 internal constant REGION_FIXED = 4;
    uint8 internal constant REGION_OLD_OPENING_AND_NEW_IDS = 8;
    uint8 internal constant REGION_CANDIDATE = 9;
    uint8 internal constant REGION_PROOFS = 10;

    /// @dev Fingerprints a sweep block adds at most (the mask control adds every non-empty set).
    uint256 internal constant SWEEP_MAX_ADDED = 2;
    /// @dev PqSig = index(1) || pk(32) || sig.
    uint256 internal constant PROOF_PK_AT = 1;
    uint256 internal constant PROOF_SIG_AT = 33;

    /// @dev Kind patterns 0-3 rotate kinds 1-4 over the slots; patterns 4-7 give every slot the same kind.
    uint256 internal constant PATTERNS = 8;
    uint256 internal constant ROTATIONS = 4;

    uint256 internal constant VALUE = 1 ether;
    uint256 internal constant TEST_BALANCE = 1_000_000 ether;

    bytes32 internal constant SEED = keccak256("glaux.test.config-grammar");
    bytes32 internal constant TAG_DUPLICATE = keccak256("glaux.test.config-grammar.duplicate");
    bytes32 internal constant TAG_OVERFLOW = keccak256("glaux.test.config-grammar.overflow");
    bytes32 internal constant FOREIGN_ROOT = keccak256("glaux.test.config-grammar.foreign-root");

    /// @dev The signed struct of spec 5.7 with its members in another order ( on the signed side).
    bytes32 internal constant CONFIG_TYPEHASH_NEW_SALT_FIRST =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 newSalt,bytes32 subject)");
    bytes32 internal constant CONFIG_TYPEHASH_NONCE_AFTER_INDEX =
        keccak256("GlauxConfig(uint8 op,uint8 index,uint16 updateNonce,bytes32 subject,bytes32 newSalt)");

    uint8 internal constant WEBAUTHN_UV = 0x04;
    uint8 internal constant HDR_RESERVED_BIT_FIRST = 5;
    uint8 internal constant HDR_RESERVED_BIT_LAST = 7;
    uint8 internal constant KIND_HIGH_NIBBLE = 0x10;
    uint256 internal constant SECP_KEY_LEN = 20;

    /// @dev sizes out of range (spec 5.2): adLen 36 and 0, cfLen 1967 and 0xffff.
    uint256 internal constant AD_LEN_BELOW_MIN = 36;
    uint256 internal constant CF_LEN_FIELD_MAX = 0xffff;
    uint256 internal constant SHORT_FIELDS_LEN = 34;
    bytes32 internal constant FIELD_FILL = 0x6161616161616161616161616161616161616161616161616161616161616161;
    /// @dev Signature positions of `_sigLengths`.
    uint256 internal constant POS_SIG0 = 0;
    uint256 internal constant POS_SIG1 = 1;
    uint256 internal constant POS_POSSESSION = 2;

    /// @dev Candidates of kind 3 or 4 reached by the null-address sweep; the test asserts it is > 0.
    uint256 internal nullSecpApplied;
    /// @dev Conditional op 4 variants applied (positions of each class, REPLACE blocks at index 0); asserted > 0.
    uint256 internal reserveApplied;

    /// @dev What a sweep asserts on every valid block of its domain.
    enum Check {
        Apply,
        PrefixStep3,
        PrefixStep4,
        PrefixStep9,
        TruncatedTailAfterOldSalt,
        Trailing,
        TrailingAfterBadCurveSig,
        TrailingAfterBadPossession,
        OpDomain,
        OpSwapBreaksIndexRule,
        RemoveReadAsReplace,
        ReplaceOfSlot3ReadAsRemove,
        IndexDomain,
        IndexBreachAfterOldSalt,
        IndexBreachAfterRoot,
        SaltRootPermutation,
        StructPermutation,
        PossessionPermutation,
        OpeningGrammar,
        OpeningCommitment,
        CurveSigLength,
        RootOrOldSalt,
        TailGrammar,
        NullSecpCandidate,
        SignedFields,
        CurveSigContent,
        PossessionContent,
        PrefixStep8,
        PrefixStep10b,
        TruncatedReserveTailAfterOldSalt,
        TrailingAfterBadProof,
        ReadAsInitReserve,
        ReadAsInitReserveAfterOldSalt,
        ReserveTailGrammar,
        OldOpeningFields,
        KeptIdMutated,
        AddedIdMutated,
        UnprovedIdAdded,
        ProofIndex,
        ProofContent,
        ProofPermutation
    }

    /// @dev One valid block of a sweep: its account, the signed operation, its calldata and layout. `calls` counts
    /// the assertions made on it and selects the callvalue of the alternating checks. For op 4, `r` is the block and
    /// `rl` its layout; `op.u` is the same memory as `r.u`, `op.digest`, `op.updateNonce` and `op.subject` (the new
    /// root) are copied from `r`, and `l` holds the head offsets with `tailAt` at PqOpeningOld.
    struct Base {
        Acct a;
        ConfigOp op;
        bytes data;
        ConfigLayout l;
        uint256 pattern;
        uint256 calls;
        ReserveOp r;
        ReserveLayout rl;
    }

    function setUp() public override {
        super.setUp();
        vm.deal(address(this), TEST_BALANCE);
        vm.etch(SLH_VERIFIER, address(new BindingSlhVerifierDouble()).code);
    }

    // ================================================================================== controls (step 14)

    // the unmutated blocks of every sweep apply, so each negative below isolates its field.
    // The domain is the eight kind patterns of this file (four rotations and four single-kind accounts); the
    // rotation-only controls of the CONFIG step tests are separate tests with their own blocks.
    function test_CONFIG_14_replaceN3_appliesOnEveryPairAndPattern() public {
        assertGt(_sweep(Check.Apply, REPLACE, 3, PATTERNS, true), 0);
    }

    // control for REPLACE with four slots.
    function test_CONFIG_14_replaceN4_appliesOnEveryPairAndPattern() public {
        assertGt(_sweep(Check.Apply, REPLACE, 4, PATTERNS, true), 0);
    }

    // control for ADD.
    function test_CONFIG_14_addN3_appliesOnEveryPairAndPattern() public {
        assertGt(_sweep(Check.Apply, ADD, 3, PATTERNS, true), 0);
    }

    // control for REMOVE.
    function test_CONFIG_14_removeN4_appliesOnEveryPairAndPattern() public {
        assertGt(_sweep(Check.Apply, REMOVE, 4, PATTERNS, true), 0);
    }

    // control for the accounts without a PQ reserve (root 0); for op 4 an account with no fingerprint.
    function test_CONFIG_14_withoutReserve_appliesOnEveryOpAndRotation() public {
        assertGt(_sweepValidOps(Check.Apply, ROTATIONS, false), 0);
    }

    // control for the REPLACE of slot 3 on four slots used by the op-swap test of step 11.
    function test_CONFIG_14_replaceOfSlot3_appliesOnEveryPair() public {
        assertGt(_sweepReplaceOfSlot3(Check.Apply), 0);
    }

    // ================================================================================ truncation (R1)
    // On one signing pair per kind pattern every prefix inside the region is cut; on every other pair the cut is at
    // each field start, one byte into the field and one byte before its end. Callvalue alternates between 0 and > 0.
    // The empty prefix and prefixes of 1-3 bytes belong to the dispatcher, not to this grammar.

    // cuts inside the opening or a curve signature fail at step 3 (steps 1-2 pass on the injected state; the
    // commitment holds whenever the opening is complete).
    function test_CONFIG_3_badEncoding_truncatedOpeningOrSigReplaceN3() public {
        assertGt(_sweep(Check.PrefixStep3, REPLACE, 3, PATTERNS, true), 0);
    }

    // step 3 cuts of REPLACE with four slots.
    function test_CONFIG_3_badEncoding_truncatedOpeningOrSigReplaceN4() public {
        assertGt(_sweep(Check.PrefixStep3, REPLACE, 4, PATTERNS, true), 0);
    }

    // step 3 cuts of ADD.
    function test_CONFIG_3_badEncoding_truncatedOpeningOrSigAddN3() public {
        assertGt(_sweep(Check.PrefixStep3, ADD, 3, PATTERNS, true), 0);
    }

    // step 3 cuts of REMOVE.
    function test_CONFIG_3_badEncoding_truncatedOpeningOrSigRemoveN4() public {
        assertGt(_sweep(Check.PrefixStep3, REMOVE, 4, PATTERNS, true), 0);
    }

    // cuts inside op, index, pqRoot, oldSalt or newSalt fail at step 4; opening and signatures are complete.
    function test_CONFIG_4_badEncoding_truncatedFixedFieldsReplaceN3() public {
        assertGt(_sweep(Check.PrefixStep4, REPLACE, 3, PATTERNS, true), 0);
    }

    // step 4 cuts of REPLACE with four slots.
    function test_CONFIG_4_badEncoding_truncatedFixedFieldsReplaceN4() public {
        assertGt(_sweep(Check.PrefixStep4, REPLACE, 4, PATTERNS, true), 0);
    }

    // step 4 cuts of ADD.
    function test_CONFIG_4_badEncoding_truncatedFixedFieldsAddN3() public {
        assertGt(_sweep(Check.PrefixStep4, ADD, 3, PATTERNS, true), 0);
    }

    // step 4 cuts of REMOVE (the block has no tail; its last cut is inside newSalt).
    function test_CONFIG_4_badEncoding_truncatedFixedFieldsRemoveN4() public {
        assertGt(_sweep(Check.PrefixStep4, REMOVE, 4, PATTERNS, true), 0);
    }

    // cuts inside newKind, newKey or the possession signature fail at step 9; X, root and index are those of
    // the valid block, so steps 5-7 pass.
    function test_CONFIG_9_badEncoding_truncatedTailReplaceN3() public {
        assertGt(_sweep(Check.PrefixStep9, REPLACE, 3, PATTERNS, true), 0);
    }

    // step 9 cuts of REPLACE with four slots.
    function test_CONFIG_9_badEncoding_truncatedTailReplaceN4() public {
        assertGt(_sweep(Check.PrefixStep9, REPLACE, 4, PATTERNS, true), 0);
    }

    // step 9 cuts of ADD.
    function test_CONFIG_9_badEncoding_truncatedTailAddN3() public {
        assertGt(_sweep(Check.PrefixStep9, ADD, 3, PATTERNS, true), 0);
    }

    // (order of the tail read): a truncated tail plus a wrong oldSalt gives BadConfig, because step 5 runs
    // before the tail is read at step 9; the same cuts with the right oldSalt give BadEncoding.
    function test_CONFIG_5_badConfig_truncatedTailWithWrongOldSalt() public {
        uint256 total = _sweep(Check.TruncatedTailAfterOldSalt, REPLACE, 3, ROTATIONS, true);
        total += _sweep(Check.TruncatedTailAfterOldSalt, REPLACE, 4, ROTATIONS, true);
        total += _sweep(Check.TruncatedTailAfterOldSalt, ADD, 3, ROTATIONS, true);
        assertGt(total, 0);
    }

    // ============================================================================ trailing byte (step 13)

    // end-of-calldata rule: a valid block plus one byte (0x00 with callvalue 0, 0xff with callvalue > 0). The
    // signatures stay valid because the digest does not cover calldata bytes, so steps 3-12 pass and step 13
    // rejects; the same bytes without the trailing byte apply.
    function test_CONFIG_13_badEncoding_trailingByteReplaceN3() public {
        assertGt(_sweep(Check.Trailing, REPLACE, 3, PATTERNS, true), 0);
    }

    // end-of-calldata rule: REPLACE with four slots.
    function test_CONFIG_13_badEncoding_trailingByteReplaceN4() public {
        assertGt(_sweep(Check.Trailing, REPLACE, 4, PATTERNS, true), 0);
    }

    // end-of-calldata rule: ADD.
    function test_CONFIG_13_badEncoding_trailingByteAddN3() public {
        assertGt(_sweep(Check.Trailing, ADD, 3, PATTERNS, true), 0);
    }

    // end-of-calldata rule: REMOVE.
    function test_CONFIG_13_badEncoding_trailingByteRemoveN4() public {
        assertGt(_sweep(Check.Trailing, REMOVE, 4, PATTERNS, true), 0);
    }

    // end-of-calldata rule (the pair that proves the end check comes after authentication): a trailing byte
    // plus an invalid sig0 or sig1 gives BadAuth at step 11, not BadEncoding; on every op, op 4 included.
    function test_CONFIG_11_badAuth_trailingByteWithBadCurveSig() public {
        assertGt(_sweepValidOps(Check.TrailingAfterBadCurveSig, ROTATIONS, true), 0);
    }

    // end-of-calldata rule: a trailing byte plus an invalid possession signature gives BadAuth (step 12).
    function test_CONFIG_12_badAuth_trailingByteWithBadPossession() public {
        uint256 total = _sweep(Check.TrailingAfterBadPossession, REPLACE, 3, ROTATIONS, true);
        total += _sweep(Check.TrailingAfterBadPossession, REPLACE, 4, ROTATIONS, true);
        total += _sweep(Check.TrailingAfterBadPossession, ADD, 3, ROTATIONS, true);
        assertGt(total, 0);
    }

    // end-of-calldata rule: at updateNonce 2^16 - 1 a block with or without a trailing byte gives Overflow
    // (step 10); steps 3-9 (for op 4, 3-8g) pass because the block is valid apart from the counter.
    function test_CONFIG_10_overflow_trailingByteAtUpdateNonceMax() public {
        for (uint256 p = 0; p < ROTATIONS; p++) {
            _expectOverflowBlocks(p);
        }
    }

    // end-of-calldata rule: a candidate equal to another slot, with or without a trailing byte, gives Duplicate
    // (step 9); steps 3-7 pass because opening, X, root and index are those of a valid block.
    function test_CONFIG_9_duplicate_trailingByteWithDuplicateCandidate() public {
        for (uint256 p = 0; p < PATTERNS; p++) {
            _expectDuplicateBlocks(3, p);
            _expectDuplicateBlocks(4, p);
        }
    }

    // ============================================================================ op and index (4, 7)

    // op 0 and 5-255 on a valid REPLACE (1-4 are the domain of step 4): step 4 rejects before any later
    // field is read.
    function test_CONFIG_4_badEncoding_opOutOfDomainReplaceN3() public {
        assertGt(_sweep(Check.OpDomain, REPLACE, 3, ROTATIONS, true), 0);
    }

    // op domain on REPLACE with four slots.
    function test_CONFIG_4_badEncoding_opOutOfDomainReplaceN4() public {
        assertGt(_sweep(Check.OpDomain, REPLACE, 4, ROTATIONS, true), 0);
    }

    // op domain on ADD.
    function test_CONFIG_4_badEncoding_opOutOfDomainAddN3() public {
        assertGt(_sweep(Check.OpDomain, ADD, 3, ROTATIONS, true), 0);
    }

    // op domain on REMOVE.
    function test_CONFIG_4_badEncoding_opOutOfDomainRemoveN4() public {
        assertGt(_sweep(Check.OpDomain, REMOVE, 4, ROTATIONS, true), 0);
    }

    // the op byte of a valid block set to another op among REPLACE, ADD and REMOVE whose index rule the block
    // breaks (REPLACE <-> ADD always; REMOVE on three slots or below slot 3; ADD on four slots; ADD and REMOVE on an
    // op 4 block at index 0). X and root are those of the valid block, so steps 5-6 pass and step 7 rejects. An op 4
    // block read as REPLACE fits index 0 and fails one step later, at step 9, on newKind 0 (the first epoch byte);
    // the error is BadEncoding in both cases.
    function test_CONFIG_7_badEncoding_opSwappedBreaksIndexRule() public {
        assertGt(_sweepValidOps(Check.OpSwapBreaksIndexRule, ROTATIONS, true), 0);
    }

    // a REMOVE block read as REPLACE of slot 3 fits the index rule (step 7 passes) but has no tail, so
    // reading newKind fails at step 9.
    function test_CONFIG_9_badEncoding_removeBlockReadAsReplace() public {
        assertGt(_sweep(Check.RemoveReadAsReplace, REMOVE, 4, PATTERNS, true), 0);
    }

    // a REPLACE of slot 3 on four slots read as REMOVE fits the index rule and leaves its tail as extra
    // bytes; the digest now covers op 3 and subject 0, so step 11 rejects before the end check of step 13.
    function test_CONFIG_11_badAuth_replaceOfSlot3ReadAsRemove() public {
        assertGt(_sweepReplaceOfSlot3(Check.ReplaceOfSlot3ReadAsRemove), 0);
    }

    // ADD on an account with four slots, at every index 0-255. X and root are valid (steps 5-6 pass), so
    // step 7 rejects.
    function test_CONFIG_7_badEncoding_addOnFourSlots() public {
        assertGt(_sweep(Check.IndexDomain, ADD, 4, ROTATIONS, true), 0);
    }

    // REMOVE on an account with three slots, at every index 0-255 (step 7).
    function test_CONFIG_7_badEncoding_removeOnThreeSlots() public {
        assertGt(_sweep(Check.IndexDomain, REMOVE, 3, ROTATIONS, true), 0);
    }

    // ADD with three slots at every index other than 3 (step 7).
    function test_CONFIG_7_badEncoding_addIndexNotThree() public {
        assertGt(_sweep(Check.IndexDomain, ADD, 3, ROTATIONS, true), 0);
    }

    // REMOVE with four slots at every index other than 3 (step 7).
    function test_CONFIG_7_badEncoding_removeIndexNotThree() public {
        assertGt(_sweep(Check.IndexDomain, REMOVE, 4, ROTATIONS, true), 0);
    }

    // REPLACE with three slots at every index 3-255 (step 7).
    function test_CONFIG_7_badEncoding_replaceIndexAtLeastN3() public {
        assertGt(_sweep(Check.IndexDomain, REPLACE, 3, ROTATIONS, true), 0);
    }

    // REPLACE with four slots at every index 4-255 (step 7).
    function test_CONFIG_7_badEncoding_replaceIndexAtLeastN4() public {
        assertGt(_sweep(Check.IndexDomain, REPLACE, 4, ROTATIONS, true), 0);
    }

    // (the BadConfig half): an index breach plus a wrong oldSalt gives BadConfig, because step 5 runs before
    // step 7; the breach alone gives BadEncoding. Covers every index rule of REPLACE, ADD, REMOVE and op 4.
    function test_CONFIG_5_badConfig_indexBreachWithWrongOldSalt() public {
        assertGt(_sweepIndexRules(Check.IndexBreachAfterOldSalt), 0);
    }

    // (the BadConfig half): an index breach on an account whose stored root differs from the opened one gives
    // BadConfig, because step 6 runs before step 7; with the stored root restored the breach gives BadEncoding.
    function test_CONFIG_6_badConfig_indexBreachWithForeignStoredRoot() public {
        assertGt(_sweepIndexRules(Check.IndexBreachAfterRoot), 0);
    }

    // ================================================================================== permuted fields

    // the five other orders of pqRoot, oldSalt and newSalt in the block (salts swapped, pqRoot after a salt,
    //...), with and without a reserve. The X preimage changes, so step 5 rejects; steps 3-4 pass.
    function test_CONFIG_5_badConfig_saltsAndRootPermuted() public {
        uint256 total = _sweepValidOps(Check.SaltRootPermutation, PATTERNS, true);
        total += _sweepValidOps(Check.SaltRootPermutation, ROTATIONS, false);
        assertGt(total, 0);
    }

    // REPLACE whose signers signed the config struct with its members permuted (subject and newSalt values
    // swapped; newSalt declared before subject; updateNonce declared after index). The calldata is valid, so steps
    // 3-10 pass and the curve signatures fail at step 11.
    function test_CONFIG_11_badAuth_signedStructPermutedReplace() public {
        uint256 total = _sweep(Check.StructPermutation, REPLACE, 3, PATTERNS, true);
        total += _sweep(Check.StructPermutation, REPLACE, 4, PATTERNS, true);
        assertGt(total, 0);
    }

    // the same on ADD and REMOVE.
    function test_CONFIG_11_badAuth_signedStructPermutedAddRemove() public {
        uint256 total = _sweep(Check.StructPermutation, ADD, 3, PATTERNS, true);
        total += _sweep(Check.StructPermutation, REMOVE, 4, PATTERNS, true);
        assertGt(total, 0);
    }

    // only the possession signature covers a permuted struct; sig0 and sig1 are valid, so step 12 rejects.
    function test_CONFIG_12_badAuth_possessionOverPermutedStruct() public {
        uint256 total = _sweep(Check.PossessionPermutation, REPLACE, 3, ROTATIONS, true);
        total += _sweep(Check.PossessionPermutation, REPLACE, 4, ROTATIONS, true);
        total += _sweep(Check.PossessionPermutation, ADD, 3, ROTATIONS, true);
        assertGt(total, 0);
    }

    // ===================================================================== one mutation per field of the block

    // One mutation per field (hdr, revealed kinds): a reserved hdr bit (5, 6, 7), i1 equal to i0, and a revealed
    // kind 0, 5, 255 or with its high nibble set. The opening is parsed first after the state guard: step 3.
    function test_CONFIG_3_badEncoding_hdrOrKindMutated() public {
        assertGt(_sweepValidOps(Check.OpeningGrammar, PATTERNS, true), 0);
    }

    // One mutation per field (revealed kinds, revealed keys, opaque slot hashes, X): a revealed kind swapped within
    // its curve, a byte of a revealed key, of an opaque slotHash or of X. The opening still parses and its
    // commitment differs, so step 3 rejects before the signatures are parsed.
    function test_CONFIG_3_badConfig_openingFieldMutated() public {
        assertGt(_sweepValidOps(Check.OpeningCommitment, PATTERNS, true), 0);
    }

    // One mutation per field (WebAuthn adLen, cfLen of sig0 and sig1): adLen 36 or 0, cfLen 1967 or
    // 65535, each a correctly signed assertion with a consistent encoding (never a length byte changed in place).
    // The opening and its commitment hold, so only the range rule of the signature grammar of step 3 rejects.
    function test_CONFIG_3_badEncoding_curveSigLengthOutOfRange() public {
        assertGt(_sweepValidOps(Check.CurveSigLength, PATTERNS, true), 0);
    }

    // One mutation per field (pqRoot, oldSalt): a byte of pqRoot or of oldSalt, with and without a reserve. Steps
    // 3-4 pass and the X preimage differs, so step 5 rejects.
    function test_CONFIG_5_badConfig_pqRootOrOldSaltMutated() public {
        uint256 total = _sweepValidOps(Check.RootOrOldSalt, PATTERNS, true);
        total += _sweepValidOps(Check.RootOrOldSalt, ROTATIONS, false);
        assertGt(total, 0);
    }

    // One mutation per field (newKind, possession adLen and cfLen): newKind 0, 5 or 255, and adLen 36 or 0 or cfLen
    // 1967 or 65535 in a WebAuthn possession signature, correctly signed by the candidate with a consistent
    // encoding. Steps 5-7 pass (valid X, root and index), so step 9 rejects.
    function test_CONFIG_9_badEncoding_newKindOrPossessionLengthMutated() public {
        uint256 total = _sweep(Check.TailGrammar, REPLACE, 3, PATTERNS, true);
        total += _sweep(Check.TailGrammar, REPLACE, 4, PATTERNS, true);
        total += _sweep(Check.TailGrammar, ADD, 3, PATTERNS, true);
        assertGt(total, 0);
    }

    // One mutation per field (newKey, V-08): a candidate of kind 3 or 4 with its 20 address bytes zeroed in the
    // calldata, the signatures left as they are. The tail parses, so step 9 rejects it with BadConfig before the
    // duplicate check and before any signature. (The CONFIG step tests cover the re-signed null candidate.)
    function test_CONFIG_9_badConfig_nullSecpCandidateBytesZeroed() public {
        uint256 total = _sweep(Check.NullSecpCandidate, REPLACE, 3, PATTERNS, true);
        total += _sweep(Check.NullSecpCandidate, REPLACE, 4, PATTERNS, true);
        total += _sweep(Check.NullSecpCandidate, ADD, 3, PATTERNS, true);
        assertGt(total, 0);
        assertGt(nullSecpApplied, 0, "no secp256k1 candidate in the domain");
    }

    // One mutation per field (newSalt, REPLACE index, newKind within its curve, newKey): each changes only the signed
    // digest (a P-256 candidate set to the zero point included), so steps 3-10 pass and step 11 rejects.
    function test_CONFIG_11_badAuth_signedFieldMutatedReplace() public {
        uint256 total = _sweep(Check.SignedFields, REPLACE, 3, PATTERNS, true);
        total += _sweep(Check.SignedFields, REPLACE, 4, PATTERNS, true);
        assertGt(total, 0);
    }

    // One mutation per field: the signed fields of ADD and REMOVE (step 11).
    function test_CONFIG_11_badAuth_signedFieldMutatedAddRemove() public {
        uint256 total = _sweep(Check.SignedFields, ADD, 3, PATTERNS, true);
        total += _sweep(Check.SignedFields, REMOVE, 4, PATTERNS, true);
        assertGt(total, 0);
    }

    // One mutation per field (sig0, sig1): r and s, and for WebAuthn the rpIdHash, the UV flag and the client data
    // fields. The grammar holds, so steps 3-10 pass and step 11 rejects.
    function test_CONFIG_11_badAuth_curveSigContentMutatedReplaceN3() public {
        assertGt(_sweep(Check.CurveSigContent, REPLACE, 3, PATTERNS, true), 0);
    }

    // One mutation per field: curve signature content of REPLACE with four slots (step 11).
    function test_CONFIG_11_badAuth_curveSigContentMutatedReplaceN4() public {
        assertGt(_sweep(Check.CurveSigContent, REPLACE, 4, PATTERNS, true), 0);
    }

    // One mutation per field: curve signature content of ADD (step 11).
    function test_CONFIG_11_badAuth_curveSigContentMutatedAddN3() public {
        assertGt(_sweep(Check.CurveSigContent, ADD, 3, PATTERNS, true), 0);
    }

    // One mutation per field: curve signature content of REMOVE (step 11).
    function test_CONFIG_11_badAuth_curveSigContentMutatedRemoveN4() public {
        assertGt(_sweep(Check.CurveSigContent, REMOVE, 4, PATTERNS, true), 0);
    }

    // One mutation per field (possession signature): r and s, and for WebAuthn the rpIdHash, the UV flag and the
    // client data fields. sig0 and sig1 are valid, so step 12 rejects.
    function test_CONFIG_12_badAuth_possessionSigContentMutatedReplaceN3() public {
        assertGt(_sweep(Check.PossessionContent, REPLACE, 3, PATTERNS, true), 0);
    }

    // One mutation per field: possession signature of REPLACE with four slots (step 12).
    function test_CONFIG_12_badAuth_possessionSigContentMutatedReplaceN4() public {
        assertGt(_sweep(Check.PossessionContent, REPLACE, 4, PATTERNS, true), 0);
    }

    // One mutation per field: possession signature of ADD (step 12).
    function test_CONFIG_12_badAuth_possessionSigContentMutatedAddN3() public {
        assertGt(_sweep(Check.PossessionContent, ADD, 3, PATTERNS, true), 0);
    }

    // ==================================================================================== INIT_RESERVE (op 4)
    // Each test runs on op 4 blocks of n = 3 and n = 4, on accounts with no fingerprint (epoch 0) and with one
    // (epoch >= 1), the four rotations of kinds 1-4 and every signing pair (`_sweepReserve`). Rows of CONFIG for op 4: step 4
    // (op 4 is in the domain), 7 (index 0 only), 8a-8g, 10b, 12b and 14 (PQ_ROOT_SLOT written, PqChanged then
    // KeyChanged).

    // CONFIG 14 (op 4); the unmutated op 4 blocks of every sweep apply: STATE_SLOT and
    // PQ_ROOT_SLOT written (and nothing else), PqChanged(newEpoch, W) then KeyChanged(updateNonce, 4, 0, root',
    // newSalt), callvalue credited.
    function test_CONFIG_14_initReserve_appliesOnEveryPairAndPattern() public {
        assertGt(_sweepReserve(Check.Apply), 0);
    }

    // CONFIG 14 (op 4); positives (0 -> 1, 2, 3, 4 and 1 -> 2, 3, 4): every non-empty set of new positions
    // on an account with no fingerprint and with one, n = 3 and n = 4.
    function test_CONFIG_14_initReserveEveryAddedSet_applies() public {
        uint256 total;
        for (uint256 p = 0; p < ROTATIONS; p++) {
            for (uint8 n = 3; n <= 4; n++) {
                total += _maskControls(_acctReserve("every mask", n, p, false), p);
                total += _maskControls(_acctReserve("every mask", n, p, true), p);
            }
        }
        // 15 sets from no fingerprint and 7 from one, per account pair.
        assertEq(total, ROTATIONS * 2 * (15 + 7), "every added set");
    }

    // (op 4): cuts inside the opening or a curve signature of an op 4 block fail at step 3.
    function test_CONFIG_3_badEncoding_truncatedOpeningOrSigInitReserve() public {
        assertGt(_sweepReserve(Check.PrefixStep3), 0);
    }

    // (op 4): cuts inside op, index, pqRoot, oldSalt or newSalt of an op 4 block fail at step 4.
    function test_CONFIG_4_badEncoding_truncatedFixedFieldsInitReserve() public {
        assertGt(_sweepReserve(Check.PrefixStep4), 0);
    }

    // (op 4): cuts inside PqOpeningOld fail at step 8a and cuts inside newKeyIds at step 8b (both BadEncoding);
    // X, root and index are those of the valid block, so steps 5-7 pass.
    function test_CONFIG_8_badEncoding_truncatedOldOpeningOrNewKeyIds() public {
        assertGt(_sweepReserve(Check.PrefixStep8), 0);
    }

    // (op 4): cuts inside ReserveProofs (no proof, inside the index, pk or signature of a proof) fail at step
    // 10b; steps 8 and 10 pass because PqOpeningOld, newKeyIds and the counter are those of the valid block.
    function test_CONFIG_10b_badEncoding_truncatedReserveProofs() public {
        assertGt(_sweepReserve(Check.PrefixStep10b), 0);
    }

    // (order of the op 4 tail read): with a wrong oldSalt a cut at PqOpeningOld, inside newKeyIds or inside a
    // proof gives BadConfig (step 5 first); with the right oldSalt the same cuts give BadEncoding (8a, 8b, 10b).
    function test_CONFIG_5_badConfig_truncatedReserveTailWithWrongOldSalt() public {
        assertGt(_sweepReserve(Check.TruncatedReserveTailAfterOldSalt), 0);
    }

    // end-of-calldata rule (constraint 2026-11-13 (b)) for op 4: a valid op 4 block plus 0x00 (callvalue 0) or
    // 0xff (callvalue > 0) is BadEncoding at step 13, after the proofs of 12b; the block alone applies.
    function test_CONFIG_13_badEncoding_trailingByteInitReserve() public {
        assertGt(_sweepReserve(Check.Trailing), 0);
    }

    // for op 4 (the end check comes after the proofs): a trailing byte plus a wrong first or last signature
    // byte of a proof gives BadAuth at step 12b, not BadEncoding.
    function test_CONFIG_12b_badAuth_trailingByteWithBadReserveProof() public {
        assertGt(_sweepReserve(Check.TrailingAfterBadProof), 0);
    }

    // (op 4 in the domain of step 4): the op byte of a REPLACE, ADD or REMOVE block set to 4 is BadEncoding
    // (step 7 when the index is not 0; at index 0 the candidate tail is read as PqOpeningOld and newKeyIds and is
    // too short, step 8a or 8b). With oldSalt also changed the same block is BadConfig: op 4 passed step 4.
    function test_CONFIG_7_badEncoding_curveBlockReadAsInitReserve() public {
        uint256 total = _sweepCurveOps(Check.ReadAsInitReserve, ROTATIONS, true);
        assertGt(total, 0);
        assertGt(reserveApplied, 0, "no REPLACE block at index 0");
    }

    // (op 4 passes step 4): see above; the BadConfig half.
    function test_CONFIG_5_badConfig_curveBlockReadAsInitReserveWithWrongOldSalt() public {
        assertGt(_sweepCurveOps(Check.ReadAsInitReserveAfterOldSalt, ROTATIONS, true), 0);
    }

    // (op 4): op 0 and 5-255 on an op 4 block with three slots: step 4 rejects before PqOpeningOld is read.
    function test_CONFIG_4_badEncoding_opOutOfDomainInitReserveN3() public {
        assertGt(_sweepReserveN(Check.OpDomain, 3), 0);
    }

    // (op 4): op domain on op 4 blocks with four slots.
    /// @dev When set, `_expectRejected` reads the recorded diff and runs its checks with gas metering paused; the
    /// account call stays metered, and `_meteredRejection` fails if it is not. Forge 1.7.1 gives a test frame 2^30 =
    /// 1,073,741,824 gas and ignores the inline gas_limit key (measured: gasleft() 1,073,720,554 under
    /// `default.gas_limit = 4000000000`), so the two N4 sweeps of INIT_RESERVE below cannot get a higher ceiling.
    /// Measured with a CLI limit of 8e9: on the single-runtime account 670M (OpDomain) and 710M (IndexDomain); with
    /// GlauxCold and GlauxChecks 1,500M and 1,549M with everything metered, 958M and 1,002M with only the checks
    /// unmetered, about 556M and 595M with the reading of the diff unmetered too. Each test holds its own gas under
    /// 95 % of 2^30 (`_gasMargin`). Per rejected block the account call grows by the jump to R
    /// (DELEGATECALL with the whole calldata), the STATICCALL to C (checkChange, the block bytes ABI-encoded) and C's
    /// reading of the block (spec §4.1, lines 792-798); the recorded diff grows by the same calldata copies. No loop
    /// is added: one jump and one STATICCALL per rejected block.
    bool internal unmeteredChecks;

    string internal constant UNMETERED_CALL = "gas: the account call ran with gas metering paused";

    function test_CONFIG_4_badEncoding_opOutOfDomainInitReserveN4() public {
        uint256 start = gasleft();
        unmeteredChecks = true;
        assertGt(_sweepReserveN(Check.OpDomain, 4), 0);
        unmeteredChecks = false;
        _gasMargin("opOutOfDomainInitReserveN4", start);
    }

    // (op 4, step 7 INIT_RESERVE j == 0): an op 4 block with three slots at every index 1-255. X and root are
    // valid, so steps 5-6 pass and step 7 rejects.
    function test_CONFIG_7_badEncoding_initReserveEveryIndexAboveZeroN3() public {
        assertGt(_sweepReserveN(Check.IndexDomain, 3), 0);
    }

    // (op 4, step 7): every index 1-255 on op 4 blocks with four slots.
    function test_CONFIG_7_badEncoding_initReserveEveryIndexAboveZeroN4() public {
        uint256 start = gasleft();
        unmeteredChecks = true;
        assertGt(_sweepReserveN(Check.IndexDomain, 4), 0);
        unmeteredChecks = false;
        _gasMargin("initReserveEveryIndexAboveZeroN4", start);
    }

    /// @notice `_meteredRejection` as an external call, so that its refusal can be observed.
    function meteredRejection(address account, uint256 value, bytes calldata data, bytes calldata err) external {
        _meteredRejection(account, value, data, err);
    }

    /// @notice MUTANT of `_expectRejected` under `unmeteredChecks`: the pause covers the account call.
    function meteredRejectionUnderPause(address account, uint256 value, bytes calldata data, bytes calldata err)
        external
    {
        vm.pauseGasMetering();
        _meteredRejection(account, value, data, err);
        vm.resumeGasMetering();
    }

    /// @notice `unmeteredChecks` never covers the account call: a rejection with the flag set passes the metering
    /// proof of `_meteredRejection`, and the mutant that pauses metering around the account call fails it. After a
    /// rejection with the flag set the metering runs again: a second rejection passes the same proof, and the gas
    /// left falls across it.
    function test_gasGuard_accountCallUnderPausedMeteringIsRefused() public {
        Acct memory a = _acct("gas guard", 3, 0, true);
        Base memory b = _base(a, REPLACE, 0, 1, 0);
        bytes memory data = CurveOps.appendByte(b.data, 0x00);
        bytes memory err = errBadEncoding();
        (bool ok, bytes memory ret) =
            address(this).call(abi.encodeCall(this.meteredRejection, (a.addr, VALUE, data, err)));
        assertTrue(ok, "control: the metered account call is refused");
        unmeteredChecks = true;
        _expectRejected(a.addr, VALUE, data, err);
        uint256 afterFirst = gasleft();
        _expectRejected(a.addr, VALUE, data, err);
        assertLt(gasleft(), afterFirst, "gas metering stayed paused after _expectRejected");
        unmeteredChecks = false;
        (ok, ret) = address(this).call(abi.encodeCall(this.meteredRejectionUnderPause, (a.addr, VALUE, data, err)));
        // The mutant reverted while paused: resume here, whatever it left.
        vm.resumeGasMetering();
        assertFalse(ok, "mutant accepted: the account call ran with gas metering paused");
        assertTrue(_hasText(ret, bytes(UNMETERED_CALL)), "mutant refused for another reason");
    }

    function _hasText(bytes memory hay, bytes memory needle) internal pure returns (bool) {
        for (uint256 i = 0; i + needle.length <= hay.length; i++) {
            bool same = true;
            for (uint256 j = 0; j < needle.length && same; j++) {
                same = hay[i + j] == needle[j];
            }
            if (same) return true;
        }
        return false;
    }

    /// @notice The gas the test used since `start` (the unmetered checks excepted), logged and held under 95 % of
    /// the 2^30 of a test frame.
    function _gasMargin(string memory label, uint256 start) internal {
        uint256 used = start - gasleft();
        emit log(GasMargin.describe(label, used));
        if (start <= GasMargin.FRAME_GAS) GasMargin.check(label, used);
    }

    // (op 4): signers signed the config struct of the op 4 block with its members permuted; steps 3-10b pass
    // and the curve signatures fail at step 11.
    function test_CONFIG_11_badAuth_signedStructPermutedInitReserve() public {
        assertGt(_sweepReserve(Check.StructPermutation), 0);
    }

    // (op 4): only the proofs are bound to a permuted config struct; sig0 and sig1 are valid, so step 12b
    // rejects.
    function test_CONFIG_12b_badAuth_proofsOverPermutedStruct() public {
        assertGt(_sweepReserve(Check.ProofPermutation), 0);
    }

    // One mutation per field (newSalt of an op 4 block): it changes only the signed digest, so step 11 rejects.
    function test_CONFIG_11_badAuth_signedFieldMutatedInitReserve() public {
        assertGt(_sweepReserve(Check.SignedFields), 0);
    }

    // One mutation per field (sig0, sig1 of an op 4 block): r, s and the WebAuthn parts; step 11 rejects.
    function test_CONFIG_11_badAuth_curveSigContentMutatedInitReserve() public {
        assertGt(_sweepReserve(Check.CurveSigContent), 0);
    }

    // One mutation per field (PqOpeningOld, epoch rule of step 8a): the zero vector with epoch 1 or 2^31, a zero
    // entry of the zero vector made non-zero at epoch 0, and a non-zero vector with epoch 0.
    function test_CONFIG_8a_badEncoding_oldOpeningEpochRuleBroken() public {
        assertGt(_sweepReserve(Check.ReserveTailGrammar), 0);
    }

    // One mutation per field (PqOpeningOld of an account with one fingerprint): a byte of the non-zero entry, the
    // high epoch byte, and a zero entry made non-zero. The opening stays canonical and root(P) differs from pqRoot,
    // so step 8c rejects.
    function test_CONFIG_8c_badConfig_oldOpeningFieldMutated() public {
        assertGt(_sweepReserve(Check.OldOpeningFields), 0);
        assertGt(reserveApplied, 0, "no account with one fingerprint");
    }

    // One mutation per field (newKeyIds at the position of the existing fingerprint): W[i] != V[i], step 8e.
    function test_CONFIG_8e_badConfig_keptNewKeyIdMutated() public {
        assertGt(_sweepReserve(Check.KeptIdMutated), 0);
        assertGt(reserveApplied, 0, "no account with one fingerprint");
    }

    // One mutation per field (newKeyIds at an added position): the set A and the proofs are unchanged and only the
    // signed subject root(newEpoch, W) changes, so steps 8-10b pass and step 11 rejects.
    function test_CONFIG_11_badAuth_addedNewKeyIdMutated() public {
        assertGt(_sweepReserve(Check.AddedIdMutated), 0);
    }

    // One mutation per field (newKeyIds at a position zero in V and W made non-zero): A gains a position that has no
    // proof, so ReserveProofs(A) cannot be read at step 10b.
    function test_CONFIG_10b_badEncoding_newKeyIdWithoutProof() public {
        assertGt(_sweepReserve(Check.UnprovedIdAdded), 0);
        assertGt(reserveApplied, 0, "no free position left");
    }

    // One mutation per field (index byte of each proof): 0xff, and the next position mod 4; step 10b.
    function test_CONFIG_10b_badEncoding_reserveProofIndexMutated() public {
        assertGt(_sweepReserve(Check.ProofIndex), 0);
    }

    // One mutation per field (each proof): a byte of pk (keccak256(pk) != W[i]) and the first and last byte of the
    // signature; steps 3-11 pass, so step 12b rejects with BadAuth.
    function test_CONFIG_12b_badAuth_reserveProofContentMutated() public {
        assertGt(_sweepReserve(Check.ProofContent), 0);
    }

    // ================================================================================================ sweeps

    /// @notice `c` on op 4 blocks: n = 3 and n = 4, with no fingerprint and with one, the four rotations of kinds
    /// 1-4 and every pair.
    function _sweepReserve(Check c) internal returns (uint256 total) {
        total = _sweepReserveN(c, 3);
        total += _sweepReserveN(c, 4);
    }

    /// @notice `c` on op 4 blocks with `n` slots, with no fingerprint and with one.
    function _sweepReserveN(Check c, uint8 n) internal returns (uint256 total) {
        total = _sweep(c, INIT_RESERVE, n, ROTATIONS, true);
        total += _sweep(c, INIT_RESERVE, n, ROTATIONS, false);
    }

    /// @notice `c` on REPLACE (n = 3, 4), ADD (n = 3) and REMOVE (n = 4) only.
    function _sweepCurveOps(Check c, uint256 patterns, bool reserve) internal returns (uint256 total) {
        total = _sweep(c, REPLACE, 3, patterns, reserve);
        total += _sweep(c, REPLACE, 4, patterns, reserve);
        total += _sweep(c, ADD, 3, patterns, reserve);
        total += _sweep(c, REMOVE, 4, patterns, reserve);
    }

    /// @notice Every non-empty set of the free positions of `a`, signed by a pair that moves with the set, applies
    /// with every effect checked. Returns the number of sets.
    function _maskControls(Acct memory a, uint256 p) internal returns (uint256 count) {
        uint8 free = _freePositions(a.keyIds);
        for (uint8 mask = 1; mask < 16; mask++) {
            if ((mask & free) != mask) continue;
            uint256 m = _memMark();
            (uint8 i0, uint8 i1) = _pairOf(a.n, p + mask);
            Base memory b = _baseReserveMask(a, i0, i1, p, mask);
            _applyAndCheck(b, mask % 2 == 0 ? 0 : VALUE);
            _memRelease(m);
            count++;
        }
    }

    /// @notice Signing pair number `k` modulo the pair count of `n` slots.
    function _pairOf(uint8 n, uint256 k) internal pure returns (uint8, uint8) {
        uint256 p = k % (n == 3 ? 3 : 6);
        uint256 q;
        for (uint8 i1 = 1; i1 < n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                if (q == p) return (i0, i1);
                q++;
            }
        }
        revert("pair out of range");
    }

    /// @notice Runs check `c` on the blocks of `op` over `patterns` kind patterns on accounts with `n` slots, on
    /// every signing pair. Every account must be unchanged afterwards. Returns the number of assertions made.
    /// @dev For op 4, `reserve` selects an account with one fingerprint; without it the vector is zero.
    function _sweep(Check c, uint8 op, uint8 n, uint256 patterns, bool reserve) internal returns (uint256 total) {
        bytes32 tag = keccak256(abi.encode(c, op, reserve));
        for (uint256 p = 0; p < patterns; p++) {
            Acct memory a = op == INIT_RESERVE ? _acctReserve(tag, n, p, reserve) : _acct(tag, n, p, reserve);
            AccountSnap memory before = _snap(a.addr);
            for (uint8 i1 = 1; i1 < n; i1++) {
                for (uint8 i0 = 0; i0 < i1; i0++) {
                    uint256 m = _memMark();
                    total += _run(c, _base(a, op, i0, i1, p));
                    _memRelease(m);
                }
            }
            _assertUnchanged(a.addr, before);
        }
    }

    /// @notice `c` on REPLACE (n = 3, 4), ADD (n = 3), REMOVE (n = 4) and INIT_RESERVE (n = 3, 4), every pair.
    function _sweepValidOps(Check c, uint256 patterns, bool reserve) internal returns (uint256 total) {
        total = _sweepCurveOps(c, patterns, reserve);
        total += _sweep(c, INIT_RESERVE, 3, patterns, reserve);
        total += _sweep(c, INIT_RESERVE, 4, patterns, reserve);
    }

    /// @notice `c` on every index rule: REPLACE with n = 3 and 4, ADD with n = 3 and 4, REMOVE with n = 3 and 4,
    /// INIT_RESERVE with n = 3 and 4.
    function _sweepIndexRules(Check c) internal returns (uint256 total) {
        total = _sweep(c, REPLACE, 3, ROTATIONS, true);
        total += _sweep(c, REPLACE, 4, ROTATIONS, true);
        total += _sweep(c, ADD, 3, ROTATIONS, true);
        total += _sweep(c, ADD, 4, ROTATIONS, true);
        total += _sweep(c, REMOVE, 3, ROTATIONS, true);
        total += _sweep(c, REMOVE, 4, ROTATIONS, true);
        total += _sweep(c, INIT_RESERVE, 3, ROTATIONS, true);
        total += _sweep(c, INIT_RESERVE, 4, ROTATIONS, false);
    }

    /// @notice `c` on REPLACE of slot 3 on four slots, every kind pattern and every signing pair.
    function _sweepReplaceOfSlot3(Check c) internal returns (uint256 total) {
        bytes32 tag = keccak256(abi.encode(c, "replace of slot 3"));
        for (uint256 p = 0; p < PATTERNS; p++) {
            Acct memory a = _acct(tag, 4, p, true);
            AccountSnap memory before = _snap(a.addr);
            for (uint8 i1 = 1; i1 < 4; i1++) {
                for (uint8 i0 = 0; i0 < i1; i0++) {
                    total += _run(c, _baseAt(a, REPLACE, i0, i1, p, 3));
                }
            }
            _assertUnchanged(a.addr, before);
        }
    }

    function _run(Check c, Base memory b) internal returns (uint256) {
        if (c == Check.Apply) _applyAndCheck(b, _parityValue(b));
        else if (c == Check.PrefixStep3) _checkPrefixes(b, 3);
        else if (c == Check.PrefixStep4) _checkPrefixes(b, 4);
        else if (c == Check.PrefixStep9) _checkPrefixes(b, 9);
        else if (c == Check.PrefixStep8) _checkPrefixes(b, REGION_OLD_OPENING_AND_NEW_IDS);
        else if (c == Check.PrefixStep10b) _checkPrefixes(b, REGION_PROOFS);
        else if (c == Check.TruncatedTailAfterOldSalt) _checkTruncatedTailAfterOldSalt(b);
        else if (c == Check.TruncatedReserveTailAfterOldSalt) _checkTruncatedTailAfterOldSalt(b);
        else if (c == Check.TrailingAfterBadProof) _checkTrailingAfterBadProof(b);
        else if (c == Check.ReadAsInitReserve) _checkReadAsInitReserve(b);
        else if (c == Check.ReadAsInitReserveAfterOldSalt) _checkReadAsInitReserveAfterOldSalt(b);
        else if (c == Check.ReserveTailGrammar) _checkReserveTailGrammar(b);
        else if (c == Check.OldOpeningFields) _checkOldOpeningFields(b);
        else if (c == Check.KeptIdMutated) _checkKeptIdMutated(b);
        else if (c == Check.AddedIdMutated) _checkAddedIdMutated(b);
        else if (c == Check.UnprovedIdAdded) _checkUnprovedIdAdded(b);
        else if (c == Check.ProofIndex) _checkProofIndex(b);
        else if (c == Check.ProofContent) _checkProofContent(b);
        else if (c == Check.ProofPermutation) _checkProofPermutations(b);
        else if (c == Check.Trailing) _checkTrailing(b);
        else if (c == Check.TrailingAfterBadCurveSig) _checkTrailingAfterBadCurveSig(b);
        else if (c == Check.TrailingAfterBadPossession) _checkTrailingAfterBadPossession(b);
        else if (c == Check.OpDomain) _checkOpDomain(b);
        else if (c == Check.OpSwapBreaksIndexRule) _checkOpSwapBreaksIndexRule(b);
        else if (c == Check.RemoveReadAsReplace) _expectByteBoth(b, b.l.opAt, REPLACE, errBadEncoding());
        else if (c == Check.ReplaceOfSlot3ReadAsRemove) _expectByteBoth(b, b.l.opAt, REMOVE, errBadAuth());
        else if (c == Check.IndexDomain) _checkIndexDomain(b);
        else if (c == Check.IndexBreachAfterOldSalt) _checkIndexBreachAfterOldSalt(b);
        else if (c == Check.IndexBreachAfterRoot) _checkIndexBreachAfterRoot(b);
        else if (c == Check.SaltRootPermutation) _checkSaltRootPermutations(b);
        else if (c == Check.StructPermutation) _checkStructPermutations(b);
        else if (c == Check.PossessionPermutation) _checkPossessionPermutations(b);
        else if (c == Check.OpeningGrammar) _checkOpeningGrammar(b);
        else if (c == Check.OpeningCommitment) _checkOpeningCommitment(b);
        else if (c == Check.CurveSigLength) _checkCurveSigLength(b);
        else if (c == Check.RootOrOldSalt) _checkRootOrOldSalt(b);
        else if (c == Check.TailGrammar) _checkTailGrammar(b);
        else if (c == Check.NullSecpCandidate) _checkNullSecpCandidate(b);
        else if (c == Check.SignedFields) _checkSignedFields(b);
        else if (c == Check.CurveSigContent) _checkCurveSigContent(b);
        else _checkPossessionContent(b);
        return b.calls;
    }

    // ======================================================================================= accounts and blocks

    /// @notice Kinds of `pattern`: patterns 0-3 rotate kinds 1-4 over the slots, patterns 4-7 repeat one kind.
    function _kinds(uint256 pattern) internal pure returns (uint8[4] memory k) {
        for (uint256 j = 0; j < 4; j++) {
            k[j] = pattern < ROTATIONS ? uint8((j + pattern) % 4 + 1) : uint8(pattern - ROTATIONS + 1);
        }
    }

    /// @notice A new account with `n` slots of kind pattern `pattern`; without `reserve` its PQ root is 0.
    function _acct(bytes32 tag, uint8 n, uint256 pattern, bool reserve) internal returns (Acct memory) {
        AccountSpec memory s =
            CurveModel.defaultSpec(keccak256(abi.encode(SEED, tag, n, pattern, reserve)), n, _kinds(pattern));
        if (!reserve) {
            s.pqEpoch = 0;
            s.keyIds[0] = 0;
            s.keyIds[1] = 0;
        }
        return _createAccount(s);
    }

    /// @notice A new account for op 4 blocks with `n` slots of kind pattern `pattern`: with `single`, one fingerprint
    /// at position pattern mod 4 and epoch 1 + pattern; otherwise the zero vector at epoch 0 (m(V) < 2 either way).
    function _acctReserve(bytes32 tag, uint8 n, uint256 pattern, bool single) internal returns (Acct memory) {
        bytes32 seed = keccak256(abi.encode(SEED, "init reserve", tag, n, pattern, single));
        AccountSpec memory s = CurveModel.defaultSpec(seed, n, _kinds(pattern));
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        if (single) {
            s.pqEpoch = uint32(1 + pattern);
            s.keyIds[pattern % 4] = ReserveRef.keyIdOf(ReserveRef.slhPk(seed, pattern % 4));
        }
        return _createAccount(s);
    }

    /// @notice A valid block of `op` signed by slots i0 < i1 of `a`. The REPLACE index and the new kind move with
    /// the pattern and the pair, so the sweeps reach every new kind and every index. For op 4 the added positions
    /// move with the pattern and the pair over the sets of at most SWEEP_MAX_ADDED free positions.
    function _base(Acct memory a, uint8 op, uint8 i0, uint8 i1, uint256 pattern) internal view returns (Base memory) {
        if (op == INIT_RESERVE) {
            uint8 mask = _sweepMask(a.keyIds, pattern + 3 * uint256(i0) + i1);
            return _baseReserveMask(a, i0, i1, pattern, mask);
        }
        uint8 index = op == REPLACE ? uint8((pattern + i0 + i1) % a.n) : 3;
        return _baseAt(a, op, i0, i1, pattern, index);
    }

    /// @notice The positions of `v` that hold zero, as a bit mask.
    function _freePositions(bytes32[4] memory v) internal pure returns (uint8 free) {
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] == 0) free |= uint8(1 << i);
        }
    }

    /// @notice Set number `sel` (modulo their count) among the non-empty sets of free positions of `v` with at most
    /// SWEEP_MAX_ADDED elements.
    function _sweepMask(bytes32[4] memory v, uint256 sel) internal pure returns (uint8) {
        uint8 free = _freePositions(v);
        uint256 count;
        for (uint8 m = 1; m < 16; m++) {
            if ((m & free) == m && ReserveRef.maskCount(m) <= SWEEP_MAX_ADDED) count++;
        }
        require(count > 0, "no free position");
        uint256 k = sel % count;
        for (uint8 m = 1; m < 16; m++) {
            if ((m & free) != m || ReserveRef.maskCount(m) > SWEEP_MAX_ADDED) continue;
            if (k == 0) return m;
            k--;
        }
        revert("unreachable");
    }

    /// @notice The op 4 block of `a` signed by i0 < i1 that adds a fresh fingerprint at every position of `mask`,
    /// for the on-chain updateNonce.
    function _baseReserveMask(Acct memory a, uint8 i0, uint8 i1, uint256 pattern, uint8 mask)
        internal
        view
        returns (Base memory b)
    {
        bytes32 tag = keccak256(abi.encode(SEED, "reserve block", a.c, i0, i1, mask));
        ReserveRequest memory q;
        q.i0 = i0;
        q.i1 = i1;
        for (uint256 i = 0; i < 4; i++) {
            q.newKeyIds[i] = a.keyIds[i];
            if (mask & (1 << i) != 0) {
                q.pks[i] = ReserveRef.slhPk(tag, i);
                q.newKeyIds[i] = ReserveRef.keyIdOf(q.pks[i]);
            }
        }
        q.newSalt = keccak256(abi.encode(tag, "new salt"));
        q.currentUpdateNonce = _updateNonce(a.addr);
        b.a = a;
        b.pattern = pattern;
        _setReserve(b, ReserveOps.build(a, q));
    }

    /// @notice Installs op 4 block `r` in `b`: the calldata, both layouts, and `b.op` sharing `r.u`.
    function _setReserve(Base memory b, ReserveOp memory r) internal pure {
        b.r = r;
        b.op.u = r.u;
        b.op.updateNonce = r.updateNonce;
        b.op.subject = r.newRoot;
        b.op.digest = r.digest;
        b.op.next = r.next;
        b.data = ReserveOps.encode(r);
        b.rl = ReserveOps.layout(r);
        b.l = _headLayout(b.rl);
    }

    /// @notice The head offsets of an op 4 block as a ConfigLayout; the tail (PqOpeningOld) starts at `tailAt`, and
    /// the candidate offsets, absent for op 4, all point there.
    function _headLayout(ReserveLayout memory rl) internal pure returns (ConfigLayout memory l) {
        l.opening = rl.opening;
        l.sig0 = rl.sig0;
        l.sig1 = rl.sig1;
        l.opAt = rl.opAt;
        l.indexAt = rl.indexAt;
        l.pqRootAt = rl.pqRootAt;
        l.oldSaltAt = rl.oldSaltAt;
        l.newSaltAt = rl.newSaltAt;
        uint256 t = rl.oldEpochAt;
        l.tailAt = t;
        l.newKindAt = t;
        l.newKeyAt = t;
        l.newSig = SigLayout(t, t, t, t, t, t, t, t);
        l.end = rl.end;
    }

    /// @notice The calldata of `b` as its fields stand now (after an in-place re-signature).
    function _encode(Base memory b) internal pure returns (bytes memory) {
        if (b.op.u.op == INIT_RESERVE) return ReserveOps.encode(b.r);
        return _configCalldata(b.op);
    }

    function _isReserve(Base memory b) internal pure returns (bool) {
        return b.op.u.op == INIT_RESERVE;
    }

    /// @notice A block of `op` at `index` signed by slots i0 < i1 of `a` for its on-chain updateNonce. ADD and
    /// REMOVE always use index 3; on an account where the op does not fit, the block breaks its index rule.
    function _baseAt(Acct memory a, uint8 op, uint8 i0, uint8 i1, uint256 pattern, uint8 index)
        internal
        view
        returns (Base memory b)
    {
        b.a = a;
        b.pattern = pattern;
        bytes32 tag = keccak256(abi.encode(SEED, op, a.n, pattern, i0, i1, index));
        bytes32 newSalt = keccak256(abi.encode(tag, "new salt"));
        if (op == REMOVE) {
            b.op = _removeOp(a, i0, i1, newSalt);
        } else {
            uint8 newKind = uint8((pattern + i0 + i1) % 4) + 1;
            uint256 newSk = CurveModel.deriveKey(tag, 0);
            if (op == REPLACE) b.op = _replaceOp(a, i0, i1, index, newKind, newSk, newSalt);
            else b.op = _addOp(a, i0, i1, newKind, newSk, newSalt);
        }
        b.data = _configCalldata(b.op);
        b.l = CurveOps.configLayout(b.op.u);
    }

    /// @notice Callvalue 0 or VALUE, alternating with the pattern and the pair.
    function _parityValue(Base memory b) internal pure returns (uint256) {
        uint256 parity = b.pattern + b.op.u.opening.i0 + b.op.u.opening.i1;
        return parity % 2 == 0 ? 0 : VALUE;
    }

    /// @notice Callvalue 0 or VALUE, alternating with every assertion made on `b`.
    function _nextValue(Base memory b) internal pure returns (uint256) {
        return b.calls % 2 == 0 ? 0 : VALUE;
    }

    /// @notice The index rule of CONFIG step 7 for REPLACE, ADD, REMOVE and INIT_RESERVE (j == 0).
    function _indexFits(uint8 op, uint8 n, uint256 index) internal pure returns (bool) {
        if (op == REPLACE) return index < n;
        if (op == ADD) return n == 3 && index == 3;
        if (op == INIT_RESERVE) return index == 0;
        return n == 4 && index == 3;
    }

    /// @notice An index that breaks the rule of the block: n for REPLACE, 0 where the op fits only at 3, and 3 where
    /// the op does not fit the account at all (ADD with four slots, REMOVE with three) or fits only at 0 (op 4).
    function _breachIndex(Base memory b) internal pure returns (uint8) {
        uint8 op = b.op.u.op;
        if (op == REPLACE) return b.a.n;
        if (_indexFits(op, b.a.n, 3)) return 0;
        return 3;
    }

    // ========================================================================================== step 14 control

    /// @notice Applies the block under a state snapshot and checks everything observable: state word, PQ root,
    /// credited value, the single KeyChanged log, and storage accesses (writes on STATE_SLOT only); then restores.
    function _applyAndCheck(Base memory b, uint256 value) internal {
        if (_isReserve(b)) {
            _applyReserveAndCheck(b, value);
            return;
        }
        assertGt(b.op.next.n, 0, "control: the block breaks its index rule");
        address account = b.a.addr;
        uint256 id = vm.snapshotState();
        uint256 st = _state(account);
        bytes32 root = _pqRootStored(account);
        uint256 balance = account.balance;
        _recordLogs();
        _recordAccesses();
        _callOk(account, value, b.data);
        _assertConfigAccesses(account);
        _expectKeyChanged(account, b.op);
        assertEq(_state(account), CurveRef.stateAfterConfig(st, b.op.next.c), "config: state word");
        assertEq(_pqRootStored(account), root, "config: PQ root changed");
        assertEq(account.balance, balance + value, "config: value not credited");
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
        b.calls++;
    }

    /// @notice Since `_recordAccesses`, the account wrote STATE_SLOT only and read STATE_SLOT and PQ_ROOT_SLOT only.
    function _assertConfigAccesses(address account) internal view {
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        assertGt(writes.length, 0, "config: no storage write");
        _assertSlotsOnly(writes, bytes32(CONFIG_STATE_SLOT), "config: write outside STATE_SLOT");
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                reads[i] == bytes32(CONFIG_STATE_SLOT) || reads[i] == bytes32(CONFIG_PQ_ROOT_SLOT),
                "config: read outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
    }

    /// @notice CONFIG 14 for op 4, under a state snapshot: STATE_SLOT = withCommitment(st + (1 << 40), c'),
    /// PQ_ROOT_SLOT = root(newEpoch, W); both written and no other slot; reads of those two slots only; exactly two
    /// account logs, PqChanged(newEpoch, W) then KeyChanged(updateNonce, 4, 0, root', newSalt); callvalue credited.
    function _applyReserveAndCheck(Base memory b, uint256 value) internal {
        ReserveOp memory r = b.r;
        address account = b.a.addr;
        uint256 id = vm.snapshotState();
        AccountSnap memory s = _snap(account);
        _recordLogs();
        _recordAccesses();
        vm.startStateDiffRecording();
        _callOkInDiff(account, value, b.data);
        _stopAndNoteLogFrames();
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        bool stateWritten;
        bool rootWritten;
        for (uint256 i = 0; i < writes.length; i++) {
            if (writes[i] == bytes32(CONFIG_STATE_SLOT)) stateWritten = true;
            else if (writes[i] == bytes32(CONFIG_PQ_ROOT_SLOT)) rootWritten = true;
            else assertTrue(false, "reserve: write outside STATE_SLOT and PQ_ROOT_SLOT");
        }
        assertTrue(stateWritten, "reserve: STATE_SLOT not written");
        assertTrue(rootWritten, "reserve: PQ_ROOT_SLOT not written");
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                reads[i] == bytes32(CONFIG_STATE_SLOT) || reads[i] == bytes32(CONFIG_PQ_ROOT_SLOT),
                "reserve: read outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
        Vm.Log[] memory logs = _accountLogs(account);
        assertEq(logs.length, 2, "reserve: account log count");
        assertEq(logs[0].topics.length, 1, "PqChanged: topic count");
        assertEq(logs[0].topics[0], PqChanged.selector, "PqChanged: not the first log");
        assertEq(logs[0].data, abi.encode(r.newEpoch, r.newKeyIds), "PqChanged: data");
        _assertKeyChangedLog(logs[1], r.updateNonce, INIT_RESERVE, 0, r.newRoot, r.u.newSalt);
        assertEq(_state(account), CurveRef.stateAfterConfig(s.state, r.next.c), "reserve: state word");
        assertEq(_pqRootStored(account), r.newRoot, "reserve: PQ root");
        assertTrue(r.newRoot != s.pqRoot, "setup: the new root equals the old one");
        assertEq(account.balance, s.balance + value, "reserve: value not credited");
        assertEq(account.codehash, s.codeHash, "reserve: code changed");
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
        b.calls++;
    }

    // ================================================================================ truncation helpers

    /// @notice Calldata region whose cuts fail at CONFIG `step`: 3 = opening and curve signatures, 4 = op, index,
    /// pqRoot, oldSalt and newSalt, 9 = newKind, newKey and the possession signature; for op 4, 8 = PqOpeningOld
    /// and newKeyIds (8a, 8b) and 10 = ReserveProofs (10b).
    function _region(Base memory b, uint8 step) internal pure returns (uint256 from, uint256 to) {
        if (step == REGION_HEAD) return (CurveOps.SELECTOR_LEN, b.l.opAt);
        if (step == REGION_FIXED) return (b.l.opAt, b.l.tailAt);
        if (step == REGION_OLD_OPENING_AND_NEW_IDS) {
            require(_isReserve(b), "region 8 needs op 4");
            return (b.rl.oldEpochAt, b.rl.proofsAt);
        }
        if (step == REGION_PROOFS) {
            require(_isReserve(b), "region 10b needs op 4");
            return (b.rl.proofsAt, b.rl.end);
        }
        require(step == REGION_CANDIDATE, "unknown region");
        return (b.l.tailAt, b.l.end);
    }

    /// @notice Every prefix in the region on the designated pair of the pattern (i1 = n - 1, i0 = pattern mod
    /// (n - 1)); on the other pairs, the cuts at each field start, one byte in and one byte before the field end.
    /// The proofs region (7,889 bytes per proof) gets the field cuts on every pair.
    function _checkPrefixes(Base memory b, uint8 step) internal {
        (uint256 from, uint256 to) = _region(b, step);
        EOpening memory e = b.op.u.opening;
        bool designated = e.i1 == b.a.n - 1 && e.i0 == b.pattern % (b.a.n - 1);
        if (designated && step != REGION_PROOFS) {
            for (uint256 len = from; len < to; len++) {
                _expectPrefix(b, len);
            }
            return;
        }
        uint256[] memory starts = _fieldStarts(b);
        for (uint256 i = 0; i + 1 < starts.length; i++) {
            uint256 s = starts[i];
            if (s < from || s >= to) continue;
            uint256 end = starts[i + 1];
            _expectPrefix(b, s);
            if (s + 1 < end) _expectPrefix(b, s + 1);
            if (end - 1 > s + 1) _expectPrefix(b, end - 1);
        }
    }

    /// @notice The start of every field of the block in calldata order, then the end; equal neighbours merged.
    function _fieldStarts(Base memory b) internal pure returns (uint256[] memory out) {
        ConfigLayout memory l = b.l;
        EOpening memory e = b.op.u.opening;
        uint256[] memory s = new uint256[](64);
        uint256 k = _push(s, 0, l.opening.hdrAt);
        for (uint256 j = 0; j < e.n; j++) {
            k = _push(s, k, l.opening.slotAt[j]);
            if (j == e.i0 || j == e.i1) k = _push(s, k, l.opening.slotAt[j] + 1);
        }
        k = _push(s, k, l.opening.xAt);
        k = _pushSig(s, k, l.sig0);
        k = _pushSig(s, k, l.sig1);
        k = _push(s, k, l.opAt);
        k = _push(s, k, l.indexAt);
        k = _push(s, k, l.pqRootAt);
        k = _push(s, k, l.oldSaltAt);
        k = _push(s, k, l.newSaltAt);
        if (b.op.u.op == REPLACE || b.op.u.op == ADD) {
            k = _push(s, k, l.newKindAt);
            k = _push(s, k, l.newKeyAt);
            k = _pushSig(s, k, l.newSig);
        }
        if (_isReserve(b)) {
            ReserveLayout memory rl = b.rl;
            k = _push(s, k, rl.oldEpochAt);
            for (uint256 i = 0; i < 4; i++) {
                k = _push(s, k, rl.oldKeyIdsAt + 32 * i);
            }
            for (uint256 i = 0; i < 4; i++) {
                k = _push(s, k, rl.newKeyIdsAt + 32 * i);
            }
            for (uint256 i = 0; i < rl.proofAt.length; i++) {
                k = _push(s, k, rl.proofAt[i]);
                k = _push(s, k, rl.proofAt[i] + PROOF_PK_AT);
                k = _push(s, k, rl.proofAt[i] + PROOF_SIG_AT);
            }
        }
        k = _push(s, k, l.end);
        out = new uint256[](k);
        for (uint256 i = 0; i < k; i++) {
            out[i] = s[i];
        }
    }

    function _push(uint256[] memory s, uint256 k, uint256 at) internal pure returns (uint256) {
        if (k > 0 && s[k - 1] == at) return k;
        s[k] = at;
        return k + 1;
    }

    function _pushSig(uint256[] memory s, uint256 k, SigLayout memory l) internal pure returns (uint256) {
        k = _push(s, k, l.at);
        k = _push(s, k, l.adAt);
        k = _push(s, k, l.cfLenAt);
        k = _push(s, k, l.fieldsAt);
        k = _push(s, k, l.rAt);
        return _push(s, k, l.sAt);
    }

    /// @notice The first `len` bytes of the block revert with exactly BadEncoding, callvalue alternating.
    function _expectPrefix(Base memory b, uint256 len) internal {
        _expectPrefixOf(b, b.data, len, errBadEncoding());
    }

    /// @notice The first `len` bytes of `data` revert with exactly `err`, callvalue alternating.
    /// @dev The length word is lowered for the call and restored afterwards, without copying.
    function _expectPrefixOf(Base memory b, bytes memory data, uint256 len, bytes memory err) internal {
        uint256 full = data.length;
        require(len <= full, "prefix longer than data");
        assembly ("memory-safe") {
            mstore(data, len)
        }
        _expectData(b, _nextValue(b), data, err);
        assembly ("memory-safe") {
            mstore(data, full)
        }
    }

    /// @notice Cuts with no tail, with newKind only, and inside the possession signature (for op 4: no PqOpeningOld,
    /// inside newKeyIds, inside the signature of the first proof): BadConfig with a wrong oldSalt (step 5 first),
    /// BadEncoding with the valid oldSalt (step 9; for op 4 steps 8a, 8b, 10b).
    function _checkTruncatedTailAfterOldSalt(Base memory b) internal {
        bytes memory wrongSalt = CurveOps.xorByte(b.data, b.l.oldSaltAt + 31, 0x01);
        uint256[3] memory cuts = _isReserve(b)
            ? [b.rl.oldEpochAt, b.rl.newKeyIdsAt + 1, b.rl.proofAt[0] + PROOF_SIG_AT + 1]
            : [b.l.tailAt, b.l.newKeyAt, b.l.newSig.rAt + 1];
        for (uint256 i = 0; i < cuts.length; i++) {
            // Twice, so that the alternating callvalue covers both 0 and > 0.
            _expectPrefixOf(b, wrongSalt, cuts[i], errBadConfig());
            _expectPrefixOf(b, wrongSalt, cuts[i], errBadConfig());
            _expectPrefixOf(b, b.data, cuts[i], errBadEncoding());
        }
    }

    // ============================================================================ trailing byte helpers

    function _checkTrailing(Base memory b) internal {
        bytes memory err = errBadEncoding();
        _expectData(b, 0, CurveOps.appendByte(b.data, 0x00), err);
        _expectData(b, VALUE, CurveOps.appendByte(b.data, 0xff), err);
        _applyAndCheck(b, _parityValue(b));
    }

    function _checkTrailingAfterBadCurveSig(Base memory b) internal {
        bytes memory err = errBadAuth();
        bytes memory badSig0 = CurveOps.xorByte(b.data, b.l.sig0.rAt + 31, 0x01);
        bytes memory badSig1 = CurveOps.xorByte(b.data, b.l.sig1.sAt + 31, 0x01);
        _expectData(b, 0, CurveOps.appendByte(badSig0, 0x00), err);
        _expectData(b, VALUE, CurveOps.appendByte(badSig1, 0xff), err);
    }

    function _checkTrailingAfterBadPossession(Base memory b) internal {
        bytes memory err = errBadAuth();
        bytes memory badR = CurveOps.xorByte(b.data, b.l.newSig.rAt + 31, 0x01);
        bytes memory badS = CurveOps.xorByte(b.data, b.l.newSig.sAt + 31, 0x01);
        _expectData(b, 0, CurveOps.appendByte(badR, 0x00), err);
        _expectData(b, VALUE, CurveOps.appendByte(badS, 0xff), err);
    }

    /// @notice Trailing byte plus the first signature byte of the first proof, and plus the last signature byte of
    /// the last proof: BadAuth at step 12b (op 4).
    function _checkTrailingAfterBadProof(Base memory b) internal {
        bytes memory err = errBadAuth();
        bytes memory badFirst = CurveOps.xorByte(b.data, b.rl.proofAt[0] + PROOF_SIG_AT, 0x01);
        bytes memory badLast = CurveOps.xorByte(b.data, b.rl.end - 1, 0x01);
        _expectData(b, 0, CurveOps.appendByte(badFirst, 0x00), err);
        _expectData(b, VALUE, CurveOps.appendByte(badLast, 0xff), err);
    }

    /// @notice REPLACE, ADD, REMOVE and INIT_RESERVE blocks at updateNonce 2^16 - 1, with and without a trailing
    /// byte: Overflow (for op 4, steps 8a-8g pass on its valid PqOpeningOld and newKeyIds).
    function _expectOverflowBlocks(uint256 p) internal {
        Acct memory a3 = _acct(TAG_OVERFLOW, 3, p, true);
        Acct memory a4 = _acct(TAG_OVERFLOW, 4, p, true);
        _setUpdateNonce(a3.addr, uint16(UPDATE_NONCE_MAX));
        _setUpdateNonce(a4.addr, uint16(UPDATE_NONCE_MAX));
        uint256 newSk = CurveModel.deriveKey(keccak256(abi.encode(TAG_OVERFLOW, p)), 0);
        uint8 newKind = uint8(p % 4) + 1;
        bytes32 salt = keccak256(abi.encode(TAG_OVERFLOW, "salt", p));
        bytes memory err = errOverflow();
        _expectBlock(a3, _replaceOp(a3, 0, 2, uint8(p % 3), newKind, newSk, salt), err);
        _expectBlock(a3, _addOp(a3, 1, 2, newKind, newSk, salt), err);
        _expectBlock(a4, _replaceOp(a4, 1, 3, uint8(p % 4), newKind, newSk, salt), err);
        _expectBlock(a4, _removeOp(a4, 0, 3, salt), err);
        Acct memory r3 = _acctReserve(TAG_OVERFLOW, 3, p, p % 2 == 0);
        Acct memory r4 = _acctReserve(TAG_OVERFLOW, 4, p, p % 2 == 1);
        _setUpdateNonce(r3.addr, uint16(UPDATE_NONCE_MAX));
        _setUpdateNonce(r4.addr, uint16(UPDATE_NONCE_MAX));
        _expectBytes(r3.addr, _base(r3, INIT_RESERVE, 0, 2, p).data, err);
        _expectBytes(r4.addr, _base(r4, INIT_RESERVE, 1, 3, p).data, err);
    }

    /// @notice REPLACE of every slot with the key of the next slot, and on three slots an ADD of an existing key,
    /// with and without a trailing byte: Duplicate.
    function _expectDuplicateBlocks(uint8 n, uint256 p) internal {
        Acct memory a = _acct(TAG_DUPLICATE, n, p, true);
        bytes memory err = errDuplicate();
        for (uint8 j = 0; j < n; j++) {
            uint8 k = uint8((j + 1) % n);
            bytes32 salt = keccak256(abi.encode(TAG_DUPLICATE, n, p, j));
            _expectBlock(a, _replaceOp(a, 0, 1, j, a.kinds[k], a.sks[k], salt), err);
        }
        if (n == 3) {
            uint8 k3 = uint8(p % 3);
            bytes32 addSalt = keccak256(abi.encode(TAG_DUPLICATE, "add", p));
            _expectBlock(a, _addOp(a, 1, 2, a.kinds[k3], a.sks[k3], addSalt), err);
        }
    }

    /// @notice The block with callvalue 0, and the block plus one byte with VALUE, revert with exactly `err` and
    /// leave the account unchanged.
    function _expectBlock(Acct memory a, ConfigOp memory op, bytes memory err) internal {
        _expectBytes(a.addr, _configCalldata(op), err);
    }

    /// @notice `data` with callvalue 0, and `data` plus one byte with VALUE, revert with exactly `err`.
    function _expectBytes(address account, bytes memory data, bytes memory err) internal {
        AccountSnap memory before = _snap(account);
        _expectRejected(account, 0, data, err);
        _expectRejected(account, VALUE, CurveOps.appendByte(data, 0x00), err);
        _assertUnchanged(account, before);
    }

    // ============================================================================== op and index helpers

    function _checkOpDomain(Base memory b) internal {
        bytes memory err = errBadEncoding();
        for (uint256 v = 0; v < 256; v++) {
            // 1-4 are in the domain of step 4 (op 4 on a curve block: `_checkReadAsInitReserve`).
            if (v >= REPLACE && v <= INIT_RESERVE) continue;
            _expectByteAlt(b, b.l.opAt, uint8(v), err);
        }
    }

    /// @dev On an op 4 block (index 0) REPLACE fits the index rule; its newKind is read at step 9 from the first
    /// byte of the PqOpeningOld epoch, which is 0 for every epoch below 2^24, so step 9 rejects it (BadEncoding).
    function _checkOpSwapBreaksIndexRule(Base memory b) internal {
        bytes memory err = errBadEncoding();
        for (uint8 v = REPLACE; v <= REMOVE; v++) {
            if (v == b.op.u.op || _indexFits(v, b.a.n, b.op.u.index)) continue;
            _expectByteAlt(b, b.l.opAt, v, err);
        }
        if (_isReserve(b)) {
            require(uint8(b.data[b.rl.oldEpochAt]) == 0, "setup: epoch reads as a candidate kind");
            _expectByteAlt(b, b.l.opAt, REPLACE, err);
        }
    }

    /// @notice A REPLACE, ADD or REMOVE block with op set to 4 (BadEncoding at step 7, or at 8a/8b at index 0).
    function _checkReadAsInitReserve(Base memory b) internal {
        if (b.op.u.index == 0) {
            require(b.l.end - b.l.tailAt < PQ_OPENING_LEN + 128, "setup: the tail reaches past newKeyIds");
            reserveApplied++;
        }
        _expectByteBoth(b, b.l.opAt, INIT_RESERVE, errBadEncoding());
    }

    /// @notice The block of `_checkReadAsInitReserve` with oldSalt also changed: BadConfig (op 4 passed step 4);
    /// then op 4 alone again (BadEncoding).
    function _checkReadAsInitReserveAfterOldSalt(Base memory b) internal {
        b.data[b.l.opAt] = bytes1(INIT_RESERVE);
        uint256 at = b.l.oldSaltAt + 31;
        _expectByteBoth(b, at, _xor(b, at, 0x01), errBadConfig());
        _expectData(b, VALUE, b.data, errBadEncoding());
    }

    function _checkIndexDomain(Base memory b) internal {
        bytes memory err = errBadEncoding();
        for (uint256 v = 0; v < 256; v++) {
            if (_indexFits(b.op.u.op, b.a.n, v)) continue;
            _expectByteAlt(b, b.l.indexAt, uint8(v), err);
        }
    }

    function _checkIndexBreachAfterOldSalt(Base memory b) internal {
        b.data[b.l.indexAt] = bytes1(_breachIndex(b));
        uint256 at = b.l.oldSaltAt + 31;
        _expectByteBoth(b, at, _xor(b, at, 0x01), errBadConfig());
        _expectData(b, 0, b.data, errBadEncoding());
    }

    function _checkIndexBreachAfterRoot(Base memory b) internal {
        b.data[b.l.indexAt] = bytes1(_breachIndex(b));
        uint256 id = vm.snapshotState();
        _setPqRoot(b.a.addr, FOREIGN_ROOT);
        _expectData(b, 0, b.data, errBadConfig());
        _expectData(b, VALUE, b.data, errBadConfig());
        assertTrue(vm.revertToStateAndDelete(id), "snapshot not restored");
        _expectData(b, VALUE, b.data, errBadEncoding());
    }

    // ================================================================================ permutation helpers

    function _checkSaltRootPermutations(Base memory b) internal {
        EUpdate memory u = b.op.u;
        bytes32[3] memory w = [u.pqRoot, u.oldSalt, u.newSalt];
        bytes memory err = errBadConfig();
        _expectWordsBoth(b, w[0], w[2], w[1], err);
        _expectWordsBoth(b, w[1], w[0], w[2], err);
        _expectWordsBoth(b, w[1], w[2], w[0], err);
        _expectWordsBoth(b, w[2], w[0], w[1], err);
        _expectWordsBoth(b, w[2], w[1], w[0], err);
    }

    /// @notice Seat votes and the possession signature made over a permuted config struct: BadAuth. Kinds 1-3 vote on
    /// the wrapped permuted struct; kind 4 votes on the readable body, where the permutation that the body can express
    /// is the swap of the subject and newSalt values.
    function _checkStructPermutations(Base memory b) internal {
        bytes32[3] memory ss = _permutedStructs(b);
        bool possession = b.op.u.op == REPLACE || b.op.u.op == ADD;
        for (uint256 i = 0; i < ss.length; i++) {
            VoteOp memory t = VoteOp(GlauxRef.wrap(b.a.addr, ss[i]), _swappedVoteBody(b));
            assertTrue(t.digest != b.op.digest, "permuted digest equals the signed digest");
            _resignCurve(b, t);
            if (possession) _resignPossession(b, ss[i]);
            _expectData(b, _nextValue(b), _encode(b), errBadAuth());
        }
    }

    /// @notice Op 4: every proof made over a permuted config digest (index, key and roots unchanged): BadAuth (12b).
    function _checkProofPermutations(Base memory b) internal {
        bytes32[3] memory ds = _permutedDigests(b);
        ReserveOp memory r = b.r;
        EPqSig[] memory valid = r.proofs;
        for (uint256 i = 0; i < ds.length; i++) {
            assertTrue(ds[i] != r.digest, "permuted digest equals the signed digest");
            EPqSig[] memory ps = new EPqSig[](valid.length);
            for (uint256 k = 0; k < valid.length; k++) {
                uint8 idx = valid[k].index;
                ps[k] = ReserveOps.proof(b.a.addr, ds[i], r.u.pqRoot, r.newRoot, idx, r.newKeyIds[idx], r.pks[idx]);
            }
            r.proofs = ps;
            _expectData(b, _nextValue(b), ReserveOps.encode(r), errBadAuth());
        }
        r.proofs = valid;
    }

    function _checkPossessionPermutations(Base memory b) internal {
        bytes32[3] memory ss = _permutedStructs(b);
        for (uint256 i = 0; i < ss.length; i++) {
            assertTrue(GlauxRef.wrap(b.a.addr, ss[i]) != b.op.digest, "permuted digest equals the signed digest");
            _resignPossession(b, ss[i]);
            _expectData(b, _nextValue(b), _configCalldata(b.op), errBadAuth());
        }
    }

    /// @notice The config struct hash with the struct members permuted: values of subject and newSalt swapped;
    /// newSalt declared before subject; updateNonce declared after index.
    function _permutedStructs(Base memory b) internal pure returns (bytes32[3] memory s) {
        ConfigOp memory op = b.op;
        EUpdate memory u = op.u;
        s[0] = keccak256(abi.encode(CurveRef.CONFIG_TYPEHASH, op.updateNonce, u.op, u.index, u.newSalt, op.subject));
        s[1] =
            keccak256(abi.encode(CONFIG_TYPEHASH_NEW_SALT_FIRST, op.updateNonce, u.op, u.index, u.newSalt, op.subject));
        s[2] = keccak256(
            abi.encode(CONFIG_TYPEHASH_NONCE_AFTER_INDEX, u.op, u.index, op.updateNonce, op.subject, u.newSalt)
        );
    }

    /// @notice The config digests of `_permutedStructs`, wrapped for the account.
    function _permutedDigests(Base memory b) internal pure returns (bytes32[3] memory d) {
        bytes32[3] memory s = _permutedStructs(b);
        for (uint256 i = 0; i < 3; i++) {
            d[i] = GlauxRef.wrap(b.a.addr, s[i]);
        }
    }

    /// @notice The readable kind 4 config vote body of the block with the subject and newSalt values swapped.
    function _swappedVoteBody(Base memory b) internal pure returns (bytes memory) {
        ConfigOp memory op = b.op;
        return configVoteBody(op.updateNonce, op.u.op, op.u.index, op.u.newSalt, op.subject);
    }

    function _resignCurve(Base memory b, VoteOp memory t) internal pure {
        EUpdate memory u = b.op.u;
        u.sig0 = CurveSigner.signOpeningVote(b.a.sks[u.opening.i0], b.a.addr, t, u.opening, 0);
        u.sig1 = CurveSigner.signOpeningVote(b.a.sks[u.opening.i1], b.a.addr, t, u.opening, 1);
    }

    function _resignPossession(Base memory b, bytes32 structHash) internal pure {
        b.op.u.newSig = CurveSigner.signStruct(b.op.u.newKind, b.op.newSk, b.a.addr, structHash);
    }

    // ============================================================================== per-field mutation helpers

    function _checkOpeningGrammar(Base memory b) internal {
        OpeningLayout memory o = b.l.opening;
        EOpening memory e = b.op.u.opening;
        bytes memory err = errBadEncoding();
        uint8 hdr = uint8(b.data[o.hdrAt]);
        for (uint8 bit = HDR_RESERVED_BIT_FIRST; bit <= HDR_RESERVED_BIT_LAST; bit++) {
            _expectByteBoth(b, o.hdrAt, hdr | (uint8(1) << bit), err);
        }
        _expectByteBoth(b, o.hdrAt, uint8(GlauxEncoder.hdrByte(e.n, e.i0, e.i0)), err);
        _expectByteBoth(b, o.slotAt[e.i0], 0, err);
        _expectByteBoth(b, o.slotAt[e.i0], 5, err);
        _expectByteBoth(b, o.slotAt[e.i0], e.kind0 | KIND_HIGH_NIBBLE, err);
        _expectByteBoth(b, o.slotAt[e.i1], 0xff, err);
    }

    function _checkOpeningCommitment(Base memory b) internal {
        OpeningLayout memory o = b.l.opening;
        EOpening memory e = b.op.u.opening;
        bytes memory err = errBadConfig();
        for (uint256 j = 0; j < e.n; j++) {
            uint256 at = o.slotAt[j];
            if (j == e.i0 || j == e.i1) {
                uint8 kind = uint8(b.data[at]);
                _expectByteBoth(b, at, _sameCurveKind(kind), err);
                _expectByteBoth(b, at + 1, _xor(b, at + 1, 0x80), err);
                uint256 last = at + GlauxEncoder.keyLen(kind);
                _expectByteBoth(b, last, _xor(b, last, 0x01), err);
            } else {
                _expectByteBoth(b, at, _xor(b, at, 0x80), err);
                _expectByteBoth(b, at + 31, _xor(b, at + 31, 0x01), err);
            }
        }
        _expectByteBoth(b, o.xAt, _xor(b, o.xAt, 0x80), err);
        _expectByteBoth(b, o.xAt + 31, _xor(b, o.xAt + 31, 0x01), err);
    }

    function _checkCurveSigLength(Base memory b) internal {
        _sigLengths(b, POS_SIG0);
        _sigLengths(b, POS_SIG1);
    }

    function _checkRootOrOldSalt(Base memory b) internal {
        bytes memory err = errBadConfig();
        uint256 root = b.l.pqRootAt;
        uint256 salt = b.l.oldSaltAt;
        _expectByteBoth(b, root, _xor(b, root, 0x80), err);
        _expectByteBoth(b, root + 31, _xor(b, root + 31, 0x01), err);
        _expectByteBoth(b, salt, _xor(b, salt, 0x80), err);
        _expectByteBoth(b, salt + 31, _xor(b, salt + 31, 0x01), err);
    }

    function _checkTailGrammar(Base memory b) internal {
        bytes memory err = errBadEncoding();
        _expectByteBoth(b, b.l.newKindAt, 0, err);
        _expectByteBoth(b, b.l.newKindAt, 5, err);
        _expectByteBoth(b, b.l.newKindAt, 0xff, err);
        _sigLengths(b, POS_POSSESSION);
    }

    /// @notice For a candidate of kind 3 or 4, its 20 address bytes set to zero: BadConfig with both callvalues.
    function _checkNullSecpCandidate(Base memory b) internal {
        if (b.op.u.newKind != CurveSigner.KIND_SECP256K1_RAW && b.op.u.newKind != CurveSigner.KIND_SECP256K1_EIP712) {
            return;
        }
        nullSecpApplied++;
        bytes memory data = _zeroed(b.data, b.l.newKeyAt, SECP_KEY_LEN);
        _expectData(b, 0, data, errBadConfig());
        _expectData(b, VALUE, data, errBadConfig());
    }

    function _checkSignedFields(Base memory b) internal {
        bytes memory err = errBadAuth();
        uint256 salt = b.l.newSaltAt;
        _expectByteAlt(b, salt, _xor(b, salt, 0x80), err);
        _expectByteAlt(b, salt + 31, _xor(b, salt + 31, 0x01), err);
        EUpdate memory u = b.op.u;
        if (u.op != REPLACE && u.op != ADD) return;
        if (u.op == REPLACE) _expectByteAlt(b, b.l.indexAt, uint8((u.index + 1) % b.a.n), err);
        uint8 swapped = _sameSigKind(u.newKind);
        if (swapped != 0) _expectByteAlt(b, b.l.newKindAt, swapped, err);
        uint256 key = b.l.newKeyAt;
        uint256 keyLast = key + u.newKey.length - 1;
        _expectByteAlt(b, key, _xor(b, key, 0x80), err);
        _expectByteAlt(b, keyLast, _xor(b, keyLast, 0x01), err);
        if (u.newKind == CurveSigner.KIND_P256_RAW || u.newKind == CurveSigner.KIND_P256_WEBAUTHN) {
            // The zero point is not a key; the change checks only the null address at step 9, so a P-256 candidate
            // of zeros changes the subject and fails the curve signatures.
            _expectData(b, _nextValue(b), _zeroed(b.data, key, u.newKey.length), err);
        }
    }

    function _checkCurveSigContent(Base memory b) internal {
        _sigContent(b, b.l.sig0, b.op.u.sig0.kind);
        _sigContent(b, b.l.sig1, b.op.u.sig1.kind);
    }

    function _checkPossessionContent(Base memory b) internal {
        _sigContent(b, b.l.newSig, b.op.u.newKind);
    }

    /// @notice WebAuthn sizes out of range at signature `pos` (sig0, sig1 or possession): adLen 36 and 0, cfLen 1967
    /// and 0xffff, callvalue 0 and VALUE (BadEncoding). Each is an assertion by the slot's (or the candidate's) secret
    /// over the block's digest with a consistent encoding, so only the range rule fails; the lengths are never
    /// mutated in place. The block's signature is restored afterwards.
    function _sigLengths(Base memory b, uint256 pos) internal {
        EUpdate memory u = b.op.u;
        ESig memory orig = _sigOf(u, pos);
        if (orig.kind != CurveSigner.KIND_P256_WEBAUTHN) return;
        bytes32 digest = pos > POS_SIG1
            ? b.op.digest
            : CurveSigner.openingVoteMessage(b.a.addr, CurveOps.configVote(b.a.addr, b.op), u.opening, pos);
        uint256 sk = pos == POS_SIG0 ? b.a.sks[u.opening.i0] : pos == POS_SIG1 ? b.a.sks[u.opening.i1] : b.op.newSk;
        uint256[2][4] memory sizes = [
            [AD_LEN_BELOW_MIN, SHORT_FIELDS_LEN],
            [uint256(0), SHORT_FIELDS_LEN],
            [CurveSigner.AD_LEN_MIN, CurveSigner.CF_LEN_MAX + 1],
            [CurveSigner.AD_LEN_MIN, CF_LEN_FIELD_MAX]
        ];
        bytes memory err = errBadEncoding();
        for (uint256 i = 0; i < sizes.length; i++) {
            uint256 m = _memMark();
            bytes memory ad = CurveSigner.authenticatorData(CurveSigner.FLAGS_UP_UV, sizes[i][0]);
            _setSigOf(u, pos, CurveSigner.webauthnSig(sk, digest, ad, _clientFields(sizes[i][1]), false));
            bytes memory data = _encode(b);
            _expectData(b, 0, data, err);
            _expectData(b, VALUE, data, err);
            _setSigOf(u, pos, orig);
            _memRelease(m);
        }
    }

    function _sigOf(EUpdate memory u, uint256 pos) internal pure returns (ESig memory) {
        if (pos == POS_SIG0) return u.sig0;
        if (pos == POS_SIG1) return u.sig1;
        return u.newSig;
    }

    function _setSigOf(EUpdate memory u, uint256 pos, ESig memory s) internal pure {
        if (pos == POS_SIG0) u.sig0 = s;
        else if (pos == POS_SIG1) u.sig1 = s;
        else u.newSig = s;
    }

    /// @notice The fields of CurveSigner.clientFields(len) (`"p":"aaa…"`), filled a word at a time so that the
    /// 65,535-byte case stays cheap.
    function _clientFields(uint256 len) internal pure returns (bytes memory f) {
        f = new bytes(len);
        uint256 words = len / 32;
        bytes32 fill = FIELD_FILL;
        assembly ("memory-safe") {
            let p := add(f, 32)
            for { let i := 0 } lt(i, words) { i := add(i, 1) } { mstore(add(p, mul(i, 32)), fill) }
        }
        for (uint256 i = words * 32; i < len; i++) {
            f[i] = "a";
        }
        if (len >= 6) {
            f[0] = '"';
            f[1] = "p";
            f[2] = '"';
            f[3] = ":";
            f[4] = '"';
            f[len - 1] = '"';
        }
    }

    /// @dev Memory of one oversized assertion is released after its calls, so a sweep does not pay the quadratic
    /// memory cost of every 65,535-byte assertion it builds. Nothing allocated after the mark outlives it.
    function _memMark() internal pure returns (uint256 m) {
        assembly {
            m := mload(0x40)
        }
    }

    function _memRelease(uint256 m) internal pure {
        assembly {
            mstore(0x40, m)
        }
    }

    /// @notice Signature content that keeps the grammar: r, s, and for WebAuthn the rpIdHash, the UV flag and the
    /// client data fields (BadAuth).
    function _sigContent(Base memory b, SigLayout memory s, uint8 kind) internal {
        bytes memory err = errBadAuth();
        _expectByteAlt(b, s.rAt + 31, _xor(b, s.rAt + 31, 0x01), err);
        _expectByteAlt(b, s.sAt + 31, _xor(b, s.sAt + 31, 0x01), err);
        if (kind != CurveSigner.KIND_P256_WEBAUTHN) return;
        uint256 flags = s.adAt + CurveSigner.FLAGS_OFFSET;
        _expectByteAlt(b, s.adAt, _xor(b, s.adAt, 0x01), err);
        _expectByteAlt(b, flags, _xor(b, flags, WEBAUTHN_UV), err);
        _expectByteAlt(b, s.fieldsAt, _xor(b, s.fieldsAt, 0x01), err);
    }

    /// @notice The other kind of the same curve and key length (1 <-> 2, 3 <-> 4).
    function _sameCurveKind(uint8 kind) internal pure returns (uint8) {
        if (kind == 1) return 2;
        if (kind == 2) return 1;
        if (kind == 3) return 4;
        return 3;
    }

    /// @notice The other kind of the same curve whose possession signature parses without a grammar error (2 -> 1,
    /// 3 <-> 4), or 0 when there is none (1 -> 2 would read r as WebAuthn lengths). For 2 -> 1 the rest of the
    /// WebAuthn signature is left as extra bytes, which step 13 would reject only after step 11.
    function _sameSigKind(uint8 kind) internal pure returns (uint8) {
        if (kind == 2) return 1;
        if (kind == 3) return 4;
        if (kind == 4) return 3;
        return 0;
    }

    // =================================================================================== op 4 per-field helpers

    /// @notice Step 8a, epoch rule of PqOpeningOld (BadEncoding): on the zero vector, epoch 1, epoch 2^31 and the
    /// last byte of a zero entry made non-zero at epoch 0; on a vector with one fingerprint, epoch 0.
    function _checkReserveTailGrammar(Base memory b) internal {
        bytes memory err = errBadEncoding();
        ReserveLayout memory rl = b.rl;
        if (b.r.oldEpoch == 0) {
            _expectByteBoth(b, rl.oldEpochAt + 3, 0x01, err);
            _expectByteBoth(b, rl.oldEpochAt, 0x80, err);
            uint256 last = rl.oldKeyIdsAt + 32 * (b.pattern % 4) + 31;
            _expectByteBoth(b, last, 0x01, err);
        } else {
            bytes memory zeroEpoch = _zeroed(b.data, rl.oldEpochAt, 4);
            _expectData(b, 0, zeroEpoch, err);
            _expectData(b, VALUE, zeroEpoch, err);
        }
    }

    /// @notice Step 8c (BadConfig) on an account with one fingerprint: the last byte of the fingerprint in V, the
    /// high byte of the epoch (the epoch stays non-zero), and a zero entry of V made non-zero. The opening stays
    /// canonical, so only root(P) == pqRoot fails.
    function _checkOldOpeningFields(Base memory b) internal {
        if (b.r.oldEpoch == 0) return;
        reserveApplied++;
        bytes memory err = errBadConfig();
        ReserveLayout memory rl = b.rl;
        for (uint256 i = 0; i < 4; i++) {
            uint256 last = rl.oldKeyIdsAt + 32 * i + 31;
            if (b.r.oldKeyIds[i] != 0) _expectByteBoth(b, last, _xor(b, last, 0x01), err);
            else _expectByteBoth(b, last, 0x01, err);
        }
        _expectByteBoth(b, rl.oldEpochAt, _xor(b, rl.oldEpochAt, 0x01), err);
    }

    /// @notice Step 8e (BadConfig): the last byte of W at the position of the existing fingerprint.
    function _checkKeptIdMutated(Base memory b) internal {
        for (uint256 i = 0; i < 4; i++) {
            if (b.r.oldKeyIds[i] == 0) continue;
            reserveApplied++;
            uint256 last = b.rl.newKeyIdsAt + 32 * i + 31;
            _expectByteBoth(b, last, _xor(b, last, 0x01), errBadConfig());
        }
    }

    /// @notice Step 11 (BadAuth): the first and the last byte of W at each added position. A and the proofs are
    /// unchanged; only the signed subject root(newEpoch, W) changes.
    function _checkAddedIdMutated(Base memory b) internal {
        bytes memory err = errBadAuth();
        for (uint256 i = 0; i < 4; i++) {
            if (b.r.oldKeyIds[i] != 0 || b.r.newKeyIds[i] == 0) continue;
            uint256 at = b.rl.newKeyIdsAt + 32 * i;
            _expectByteAlt(b, at, _xor(b, at, 0x80), err);
            _expectByteAlt(b, at + 31, _xor(b, at + 31, 0x01), err);
        }
    }

    /// @notice Step 10b (BadEncoding): a position zero in V and in W made non-zero in W. A gains it, and the calldata
    /// holds one proof fewer than ReserveProofs(A) needs (each proof has a fixed length).
    function _checkUnprovedIdAdded(Base memory b) internal {
        for (uint256 i = 0; i < 4; i++) {
            if (b.r.oldKeyIds[i] != 0 || b.r.newKeyIds[i] != 0) continue;
            reserveApplied++;
            _expectByteBoth(b, b.rl.newKeyIdsAt + 32 * i + 31, 0x01, errBadEncoding());
        }
    }

    /// @notice Step 10b (BadEncoding): the index byte of each proof set to 0xff and to the next position mod 4.
    function _checkProofIndex(Base memory b) internal {
        bytes memory err = errBadEncoding();
        for (uint256 k = 0; k < b.rl.proofAt.length; k++) {
            uint256 at = b.rl.proofAt[k];
            uint8 index = uint8(b.data[at]);
            _expectByteBoth(b, at, 0xff, err);
            _expectByteBoth(b, at, (index + 1) % 4, err);
        }
    }

    /// @notice Step 12b (BadAuth): in each proof the first and the last byte of pk (keccak256(pk) != W[i]) and the
    /// first and the last byte of the signature.
    function _checkProofContent(Base memory b) internal {
        bytes memory err = errBadAuth();
        for (uint256 k = 0; k < b.rl.proofAt.length; k++) {
            uint256 pk = b.rl.proofAt[k] + PROOF_PK_AT;
            uint256 sig = b.rl.proofAt[k] + PROOF_SIG_AT;
            _expectByteAlt(b, pk, _xor(b, pk, 0x80), err);
            _expectByteAlt(b, pk + 31, _xor(b, pk + 31, 0x01), err);
            _expectByteAlt(b, sig, _xor(b, sig, 0x01), err);
            _expectByteAlt(b, sig + SLH_SIG_LEN - 1, _xor(b, sig + SLH_SIG_LEN - 1, 0x01), err);
        }
    }

    // ======================================================================================= expectation helpers

    function _xor(Base memory b, uint256 at, uint8 mask) internal pure returns (uint8) {
        return uint8(b.data[at]) ^ mask;
    }

    /// @notice A copy of `data` with `len` bytes from `at` set to zero.
    function _zeroed(bytes memory data, uint256 at, uint256 len) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        for (uint256 i = 0; i < len; i++) {
            out[at + i] = 0;
        }
    }

    function _expectData(Base memory b, uint256 value, bytes memory data, bytes memory err) internal {
        _expectRejected(b.a.addr, value, data, err);
        b.calls++;
    }

    function _expectRejected(address account, uint256 value, bytes memory data, bytes memory err) internal {
        AccountSnap memory before = _snap(account);
        uint256 presenter = address(this).balance;
        uint256 m = _memMark();
        vm.startStateDiffRecording();
        _meteredRejection(account, value, data, err);
        // The account call above is metered, and `_meteredRejection` proves it; the reading of the recorded diff and
        // its checks are not metered on the sweeps that set `unmeteredChecks` (see there). The pause starts only here.
        if (unmeteredChecks) vm.pauseGasMetering();
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        _assertNoOperationalCall(account, diff);
        for (uint256 i = 0; i < diff.length; i++) {
            for (uint256 j = 0; j < diff[i].storageAccesses.length; j++) {
                VmSafe.StorageAccess memory s = diff[i].storageAccesses[j];
                if (s.isWrite) assertTrue(s.reverted, "rejected config: kept write");
            }
        }
        // The recorded diff carries the calldata of every frame; its memory is released after the checks.
        _memRelease(m);
        if (unmeteredChecks) vm.resumeGasMetering();
        _assertUnchanged(account, before);
        assertEq(address(this).balance, presenter, "rejected config: presenter balance");
    }

    /// @notice No operational call by the account and no CALLCODE. The clone's delegation targets IMPL with the
    /// expected clone caller; the core delegations and the calls of R and C have the shape of `CoreFrames.check`.
    /// From the account frame, precompiles 0x01-0x11, 0x100 and P256_SOFT may use CALL or STATICCALL; SLH_VERIFIER
    /// is reached by C only (spec §5.1, line 1360).
    function _assertNoOperationalCall(address account, VmSafe.AccountAccess[] memory diff) internal view {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(diff, account);
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory x = diff[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected config: CALLCODE");
            // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
            // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422). Every other one is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, diff, i)) {
                assertEq(x.account, IMPL, "rejected config: unexpected delegation");
                assertEq(x.accessor, address(this), "rejected config: delegate caller");
                delegates++;
            }
            if (x.accessor != account || !CoreFrames.byAccountFrame(core, i)) continue;
            uint160 target = uint160(x.account);
            if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                assertTrue(verifier, "rejected config: STATICCALL outside verifiers and precompiles");
            } else if (x.kind == VmSafe.AccountAccessKind.Call) {
                bool backend = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                assertTrue(backend, "rejected config: operational CALL");
            }
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263). SLH_VERIFIER is reached by C only (line 1360).
        CoreFrames.checkOperation(diff, core);
        assertEq(delegates, 1, "rejected config: delegate count");
    }

    /// @notice The account call of a rejection, with its exact revert data, and the proof that it was metered: with gas
    /// metering paused gasleft() does not move, so a call that used no gas ran unmetered.
    function _meteredRejection(address account, uint256 value, bytes memory data, bytes memory err) internal {
        uint256 before = gasleft();
        _expectRevert(account, value, data, err);
        require(gasleft() < before, UNMETERED_CALL);
    }

    /// @notice Byte `at` set to `v`: the exact revert with callvalue 0 and with VALUE; the byte is restored.
    function _expectByteBoth(Base memory b, uint256 at, uint8 v, bytes memory err) internal {
        bytes1 old = b.data[at];
        b.data[at] = bytes1(v);
        _expectData(b, 0, b.data, err);
        _expectData(b, VALUE, b.data, err);
        b.data[at] = old;
    }

    /// @notice Byte `at` set to `v`: the exact revert with the alternating callvalue; the byte is restored.
    function _expectByteAlt(Base memory b, uint256 at, uint8 v, bytes memory err) internal {
        bytes1 old = b.data[at];
        b.data[at] = bytes1(v);
        _expectData(b, _nextValue(b), b.data, err);
        b.data[at] = old;
    }

    /// @notice The pqRoot, oldSalt and newSalt words set to the given values, callvalue 0 and VALUE; restored.
    function _expectWordsBoth(Base memory b, bytes32 root, bytes32 oldSalt, bytes32 newSalt, bytes memory err)
        internal
    {
        EUpdate memory u = b.op.u;
        _writeWord(b.data, b.l.pqRootAt, root);
        _writeWord(b.data, b.l.oldSaltAt, oldSalt);
        _writeWord(b.data, b.l.newSaltAt, newSalt);
        _expectData(b, 0, b.data, err);
        _expectData(b, VALUE, b.data, err);
        _writeWord(b.data, b.l.pqRootAt, u.pqRoot);
        _writeWord(b.data, b.l.oldSaltAt, u.oldSalt);
        _writeWord(b.data, b.l.newSaltAt, u.newSalt);
    }

    function _writeWord(bytes memory data, uint256 at, bytes32 w) internal pure {
        require(at + 32 <= data.length, "word out of range");
        assembly ("memory-safe") {
            mstore(add(add(data, 32), at), w)
        }
    }
}

/// @notice V-08, birth part (spec 5.2: "the null secp address at birth or as a change candidate stays BadConfig
/// before the proof of possession"; spec 5.8 initialize step 5 and INIT step 5: for kind 3/4 the address must be
/// non-zero, else BadConfig, before slotHash and before every proof of step 6). The change part is in the CONFIG
/// step 9 tests of this group.
/// @dev Births with m = 0 only (salt 0, epoch 0, zero vector); every slot j of n = 3 and n = 4 holds the null
/// address of kind 3 and of kind 4 in turn, the other slots real keys of every kind with valid proofs. The opening
/// commits the null address (slotHash(kind, 20 zero bytes)), so steps 1-4 pass on the clone at create2Address(c).
contract ConfigBirthNullSecpTest is BirthKit {
    uint256 internal constant BIRTH_VALUE = 0.5 ether;
    /// @dev Bytes of a CurveSig of kind 3 or 4 for the null slot: well formed (64 bytes), never a signature.
    bytes32 internal constant FILLER_WORD = bytes32(uint256(1));
    bytes32 internal constant NULL_SEED = keccak256("glaux.test.config-grammar.null-birth");

    // INIT 5 BadConfig; V-08 (birth part: slot 0 and every other slot of a birth opening). Through SEL_INIT on
    // the clone, callvalue 0 and > 0: BadConfig, the state word and the PQ root stay 0, no storage write is kept.
    // The control is the same birth with a real key of the same kind in slot j: it is born.
    function test_INIT_5_badConfig_nullSecpSlotInBirthOpening() public {
        uint256 cases;
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 kind = 3; kind <= 4; kind++) {
                for (uint8 j = 0; j < n; j++) {
                    _controlBorn(n, kind, j);
                    BBirth memory b = _nullBirth(n, kind, j, false);
                    createClone(b.c);
                    _expectInitRejected(b, initCalldata(b.segment), errBadConfig());
                    cases++;
                }
            }
        }
        assertEq(cases, 2 * (3 + 4), "cases");
    }

    // INIT 5 BadConfig; V-08 (birth part) through GlauxEntry with no clone yet (ENTRY steps 2-4: the segment
    // parses and H.c == c, Nick creates the clone, initialize reverts and Entry bubbles the revert data): BadConfig,
    // and the clone creation is undone with the revert.
    function test_INIT_5_badConfig_nullSecpSlotThroughEntry() public {
        installEntry();
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 kind = 3; kind <= 4; kind++) {
                uint8[2] memory slots = [uint8(0), n - 1];
                for (uint256 s = 0; s < slots.length; s++) {
                    BBirth memory b = _nullBirth(n, kind, slots[s], false);
                    bytes memory data = entryCalldata(b.c, b.segment, "");
                    _expectEntryRejected(b, 0, data);
                    _expectEntryRejected(b, BIRTH_VALUE, data);
                    assertEq(b.acct.code.length, 0, "rejected birth: the clone was kept");
                }
            }
        }
    }

    // Order pair "null secp slot + broken proof" (INIT 5 before 6; V-08 "BadConfig before the proof"): a broken
    // proof of the next slot alone is BadAuth (step 6), the null slot alone is BadConfig, both together BadConfig.
    function test_INIT_order_5over6_nullSecpSlotAndBrokenProof() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 kind = 3; kind <= 4; kind++) {
                for (uint8 j = 0; j < n; j++) {
                    BBirth memory broken = _realBirth(n, kind, j, true);
                    createClone(broken.c);
                    _expectInitRejected(broken, initCalldata(broken.segment), errBadAuth());
                    BBirth memory both = _nullBirth(n, kind, j, true);
                    createClone(both.c);
                    _expectInitRejected(both, initCalldata(both.segment), errBadConfig());
                }
            }
        }
    }

    /// @notice `_assertBirthRejectDiff` as an external call, so that its refusal can be observed.
    function birthRejectOracle(address account, address caller, Vm.AccountAccess[] memory diff) external pure {
        _assertBirthRejectDiff(account, caller, diff);
    }

    /// @notice The oracle of the refused births follows the fingerprints of the birth (spec §5.8): a refused
    /// birth with m = 0 that jumped to R is refused by it. The mutant replaces the implementation by a runtime that
    /// jumps to R with the clone's whole calldata, drops the result and reverts with the error of the real refusal.
    /// Control: the real implementation refuses the same birth at step 6, with no jump, and the oracle accepts it.
    function test_birthRejectOracle_jumpWithoutFingerprintsIsRefused() public {
        BBirth memory broken = _realBirth(3, 3, 0, true);
        createClone(broken.c);
        bytes memory data = initCalldata(broken.segment);
        _expectInitRejected(broken, data, errBadAuth());

        uint256 id = vm.snapshotState();
        // CALLDATASIZE, PUSH0, PUSH0, CALLDATACOPY, PUSH0, PUSH0, CALLDATASIZE, PUSH0, PUSH20 COLD, GAS, DELEGATECALL,
        // POP, then PUSH4 BadAuth(), PUSH0, MSTORE, PUSH1 4, PUSH1 28, REVERT.
        vm.etch(
            IMPL_ADDR,
            abi.encodePacked(
                hex"365f5f375f5f365f73", COLD_ADDR, hex"5af45063", bytes4(errBadAuth()), hex"5f526004601cfd"
            )
        );
        startDiff();
        (bool ok, bytes memory ret) = broken.acct.call(data);
        Vm.AccountAccess[] memory diff = stopDiff();
        assertFalse(ok, "fixture: the mutant birth succeeds");
        assertEq(ret, errBadAuth(), "fixture: the mutant birth reverts with other data");
        (ok, ret) = address(this).call(abi.encodeCall(this.birthRejectOracle, (broken.acct, address(this), diff)));
        assertFalse(ok, "mutant accepted: a birth without fingerprints jumped to R");
        assertEq(
            ret,
            abi.encodeWithSignature("Error(string)", "core: a birth without fingerprints jumped to R"),
            "mutant refused for another reason"
        );
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    function _expectEntryRejected(BBirth memory b, uint256 value, bytes memory data) internal {
        startDiff();
        expectRevertExactKeepsBalances(ENTRY_ADDR, value, data, errBadConfig());
        _assertBirthRejectDiff(b.acct, ENTRY_ADDR, stopDiff());
    }

    function _assertBirthRejectDiff(address account, address caller, Vm.AccountAccess[] memory diff) internal pure {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(diff, account);
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.AccountAccess memory x = diff[i];
            for (uint256 j = 0; j < x.storageAccesses.length; j++) {
                Vm.StorageAccess memory s = x.storageAccesses[j];
                if (s.isWrite) assertTrue(s.reverted, "rejected birth: kept write");
            }
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected birth: CALLCODE");
            // The jump of I to R at step 7 (m >= 1) is inside the core: CoreFrames proves its shape below (spec §5.1,
            // lines 1365-1366 and 1381; §5.8, lines 2065-2068). Every other delegation is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, diff, i)) {
                assertEq(x.account, IMPL_ADDR, "rejected birth: unexpected delegation");
                assertEq(x.accessor, caller, "rejected birth: delegate caller");
                delegates++;
            }
            if (x.accessor != account || !CoreFrames.byAccountFrame(core, i)) continue;
            bool isStatic = x.kind == VmSafe.AccountAccessKind.StaticCall;
            if (!isStatic && x.kind != VmSafe.AccountAccessKind.Call) continue;
            uint160 target = uint160(x.account);
            // SLH_VERIFIER is reached by C only, after the jump (spec §5.1, line 1360; §5.8, lines 2065-2066).
            bool backend = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT_ADDR;
            assertTrue(backend, "rejected birth: operational call");
        }
        assertGt(delegates, 0, "rejected birth: no delegation observed");
        // R and C: closed call lists. The jumps of a refused birth follow `CoreFrames.jumpBounds` of its calldata:
        // none with m = 0 or with a birth opening that cannot be read, at most one with m >= 1 (spec §5.8,
        // and spec §5.1, lines 1372-1388, 1410-1415. C: lines 1262-1263).
        CoreFrames.checkOperation(diff, core);
    }

    /// @notice SEL_INIT `data` on the clone of `b` reverts with exactly `err` with callvalue 0 and BIRTH_VALUE; the
    /// clone keeps state word 0 and PQ root 0 and no storage write of the call survives.
    function _expectInitRejected(BBirth memory b, bytes memory data, bytes memory err) internal {
        uint256[2] memory values = [uint256(0), BIRTH_VALUE];
        for (uint256 i = 0; i < values.length; i++) {
            startDiff();
            expectRevertExactKeepsBalances(b.acct, values[i], data, err);
            _assertBirthRejectDiff(b.acct, address(this), stopDiff());
            assertEq(stateOf(b.acct), 0, "rejected birth: state word");
            assertEq(pqRootOf(b.acct), bytes32(0), "rejected birth: PQ root");
        }
    }

    /// @notice The birth of `_nullBirth(n, kind, j, false)` with a real key of `kind` in slot j: initialize succeeds
    /// and writes withCommitment(ANCHORED, c) and root 0; the state is restored afterwards.
    function _controlBorn(uint8 n, uint8 kind, uint8 j) internal {
        uint256 id = vm.snapshotState();
        BBirth memory b = _realBirth(n, kind, j, false);
        createClone(b.c);
        callOkValue(b.acct, 0, initCalldata(b.segment));
        assertEq(stateOf(b.acct), birthWord(b.c), "control: state after birth");
        assertEq(pqRootOf(b.acct), bytes32(0), "control: PQ root after birth");
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
    }

    /// @notice Slot j holds the null address of `kind` with a filler CurveSig; with `breakNext`, the proof of slot
    /// j + 1 (mod n) has its last byte flipped.
    function _nullBirth(uint8 n, uint8 kind, uint8 j, bool breakNext) internal pure returns (BBirth memory) {
        BKey[4] memory keys = _otherKeys(n, kind, j);
        keys[j] = BKey({kind: kind, sk: 0, key: abi.encodePacked(address(0))});
        return _birthOf(n, keys, j, breakNext);
    }

    /// @notice The same birth as `_nullBirth` with a real key of `kind` in slot j.
    function _realBirth(uint8 n, uint8 kind, uint8 j, bool breakNext) internal pure returns (BBirth memory) {
        BKey[4] memory keys = _otherKeys(n, kind, j);
        keys[j] = makeKey(kind, uint256(keccak256(abi.encode(NULL_SEED, "real", n, kind, j))));
        return _birthOf(n, keys, j, breakNext);
    }

    /// @notice Keys of every slot but j: kinds 1-4 rotating with j, distinct seeds.
    function _otherKeys(uint8 n, uint8 kind, uint8 j) internal pure returns (BKey[4] memory keys) {
        for (uint8 q = 0; q < n; q++) {
            if (q == j) continue;
            uint8 k = uint8((q + j + kind) % 4) + 1;
            keys[q] = makeKey(k, uint256(keccak256(abi.encode(NULL_SEED, n, kind, j, q))));
        }
    }

    /// @notice The m = 0 birth of `keys`: every slot with a private key signs its birth struct; a slot without one
    /// (the null address) gets the filler CurveSig. With `breakNext` the proof of slot j + 1 (mod n) is broken.
    function _birthOf(uint8 n, BKey[4] memory keys, uint8 j, bool breakNext) internal pure returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h = birthOpening(n, keys);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint8 q = 0; q < n; q++) {
            bytes memory sig = keys[q].sk == 0
                ? abi.encodePacked(FILLER_WORD, FILLER_WORD)
                : signBirth(keys[q], b.c, q, b.h.slotHashes[q]);
            b.proofs[q] = curveProof(keys[q], sig);
        }
        if (breakNext) {
            uint8 next = uint8((j + 1) % n);
            bytes memory p = bytes.concat(b.proofs[next]);
            p[p.length - 1] = bytes1(uint8(p[p.length - 1]) ^ 0x01);
            b.proofs[next] = p;
        }
        b.segment = rebuildSegment(b);
    }
}
