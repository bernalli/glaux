// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 58 real verifications per test (the gas bisections), none in setUp.
//
// Order of the checks of pqSpend (spec §7.8 pseudocode; §5.6 port 3; §6.2 PqPair), one negative per step, and the
// pairs of defects where the lower step decides. Starting state: PqSpendBase.installPostMigra (vm.store, see its
// header); the test of group 0 states which bits and fields it writes.

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {
    Json,
    PqbJson,
    HashOpen,
    Delivery,
    PqbRevertingVerifier,
    PqbWordVerifier,
    PqbSizedVerifier
} from "../pq/PqbKit.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {PqSpendBase, PqSpendOogVerifier} from "./PqSpendBase.sol";

contract PqSpendUpgradeEcho {
    fallback(bytes calldata data) external payable returns (bytes memory) {
        return abi.encode(address(this), msg.sender, keccak256(data));
    }
}

contract PqSpendSecondLegVerifier {
    bytes32 private immutable FIRST_KEY;
    bytes32 private immutable SECOND_KEY;
    bool private immutable REVERT_SECOND;

    constructor(bytes32 first, bytes32 second, bool revertSecond) {
        FIRST_KEY = first;
        SECOND_KEY = second;
        REVERT_SECOND = revertSecond;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        (bytes memory pk,,,) = abi.decode(data[4:], (bytes, bytes, bytes, bytes));
        require(pk.length == 32, "key size");
        if (bytes32(pk) == FIRST_KEY) return abi.encode(uint256(1));
        require(bytes32(pk) == SECOND_KEY, "unexpected key");
        if (REVERT_SECOND) revert("verifier down");
        return abi.encode(type(uint256).max);
    }
}

contract PqSpendOrderTest is PqSpendBase {
    using PqbJson for Json;

    // ------------------------------------------------------------------------------- group 0: the helper

    /// @notice The helper writes exactly the word that the spec gives after initialize and MIGRA with k = 0:
    /// nonce [0,40) = 0 and updateNonce [40,56) = 0 (spec §5.4, r.1528-1529); MODE_PQ (56) on (§7.8 migra, «commit
    /// STATE_SLOT = st | MODE_PQ»); LOCK (57) off; ROTATED (58) and ANCHORED (60) on with the high 192 bits of c
    /// (§5.4, r.1558: initialize writes withCommitment(ANCHORED, H.c)); UPGRADED (59) off (§5.4, r.1533); bits 61-63
    /// zero (§5.4, r.1535); PQ_ROOT_SLOT = root(pqEpoch, keyIds) of the birth opening (§5.3, r.1478-1481; §5.5,
    /// r.1594: MIGRA keeps the anchor without certificates); MODULE_SLOT and MODULE_HASH_SLOT (0,0) and 0 (§7.8 migra
    /// with module 0); PUBLISHED_SLOT 0. The same five slots are those the vector declares after its MIGRA step.
    function test_PQSPEND_0_postMigraHelper_writesTheSpecWord() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        Json memory j = load(V5_CALLS1);
        bytes32[5] memory declared;
        declared[0] = bytes32(bytesAt(j, "steps[1].expected.slots.state"));
        declared[1] = bytes32(bytesAt(j, "steps[1].expected.slots.pqRoot"));
        declared[2] = bytes32(bytesAt(j, "steps[1].expected.slots.module"));
        declared[3] = bytes32(bytesAt(j, "steps[1].expected.slots.moduleHash"));
        declared[4] = bytes32(bytesAt(j, "steps[1].expected.slots.published"));
        assertFiveSlots(declared, "helper against the slots the vector declares after MIGRA");
        uint256 st = stateWord();
        assertEq(st & NONCE_MAX, 0, "nonce");
        assertEq((st >> 40) & 0xffff, 0, "updateNonce");
        assertTrue(st & MODE_PQ != 0, "MODE_PQ on");
        assertEq(st & LOCK, 0, "LOCK off");
        assertTrue(st & ROTATED != 0, "ROTATED on");
        assertEq(st & UPGRADED, 0, "UPGRADED off");
        assertTrue(st & ANCHORED != 0, "ANCHORED on");
        assertEq(st & RESERVED_BITS, 0, "reserved bits");
        assertEq(st >> 64, uint256(k.c) >> 64, "commitmentHigh = high 192 bits of the birth commitment");
        HashOpen memory h = birthOpening(j);
        assertEq(h.pqEpoch, 1, "birth epoch with fingerprints");
        assertEq(vm.load(acct, bytes32(PQ_ROOT_SLOT)), GlauxRef.pqRoot(h.pqEpoch, h.keyIds), "anchor = birth root");
        assertEq(
            acct,
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, k.c, initHashOf(IMPL_ADDR)))))),
            "account = CREATE2 address of the birth commitment"
        );
    }

    /// @notice The same helper at nonce 2^40 - 2 gives the pre-state that the counter-limit vector declares.
    function test_PQSPEND_0_postMigraHelper_matchesTheDeclaredPreStateAtNonceLimit() public {
        installPostMigra(V13_NONCE, 0, NONCE_MAX - 1);
        Json memory j = load(V13_NONCE);
        bytes32[5] memory declared;
        declared[0] = bytes32(bytesAt(j, "pre.slots.state"));
        declared[1] = bytes32(bytesAt(j, "pre.slots.pqRoot"));
        declared[2] = bytes32(bytesAt(j, "pre.slots.module"));
        declared[3] = bytes32(bytesAt(j, "pre.slots.moduleHash"));
        declared[4] = bytes32(bytesAt(j, "pre.slots.published"));
        assertFiveSlots(declared, "helper against the declared pre-state");
    }

    /// @notice Premise of every positive: on the state of the helper, both legs of each vector wire verify with the
    /// real verifier on d_PQSPEND as the spec computes it (spec §5.7: root, chainId, nonce, validUntil, callsHash,
    /// wrapped with the account), and that d is the topic of Executed that the vector declares for the step. On
    /// another chainId the same legs do not verify.
    function test_PQSPEND_0_vectorPairsVerifyOnTheSpecDigest() public {
        string[6] memory ids = [V5_CALLS0, V5_CALLS1, V5_CALLS2, V5_CALLS255, V5_OTHER_CHAIN_CALLS1, V1_M2];
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < ids.length; i++) {
            Case memory k = installPostMigra(ids[i], SPEND_STEP, 0);
            _pairVerifies(k, true, ids[i]);
            Json memory j = load(ids[i]);
            assertEq(
                bytes32(bytesAt(j, "steps[2].expected.events[0].topics[0]")), digestOf(k), "declared Executed topic"
            );
            if (i == 1) {
                vm.chainId(31338);
                _pairVerifies(k, false, "chain 31337 legs on chain 31338");
            }
            vm.revertToState(snap);
        }
        Case memory last = installPostMigra(V13_NONCE, 1, NONCE_MAX);
        _pairVerifies(last, true, "nonce 2^40 - 1");
    }

    function _pairVerifies(Case memory k, bool expected, string memory label) internal view {
        bytes32 d = digestOf(k);
        bool a = slhAccepts(bytes32(slice(k.wire, LEG_A + 1, LEG_A + 33)), d, slice(k.wire, LEG_A + 33, LEG_B));
        assertEq(a, expected, string.concat(label, ": first leg on d"));
        if (!expected) return;
        bool b = slhAccepts(bytes32(slice(k.wire, LEG_B + 1, LEG_B + 33)), d, slice(k.wire, LEG_B + 33, CALLS_AT));
        assertEq(b, expected, string.concat(label, ": second leg on d"));
    }

    // ------------------------------------------------------------------- group 1, step 1: state guard

    /// @notice Spec §7.8: MODE_PQ off ⇒ BadState, before any access to the checks contract (§5.6, r.1762).
    function test_PQSPEND_1_BadState_modePqOff_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeState(k.st & ~MODE_PQ);
        expectNoChecksNoVerifier();
        spendRejected(k.wire, errBadState(), "MODE_PQ off");
    }

    /// @notice The reachable state before MIGRA, after a real birth: pqSpend ⇒ BadState with no access to C.
    function test_PQSPEND_1_BadState_beforeMigraAfterRealBirth() public {
        Json memory j = load(V1_M2);
        HashOpen memory h = birthOpening(j);
        installAccount(j, h.c);
        Delivery memory born = deliver(stepWire(j, 0), 0);
        if (!born.ok) assertEq(born.ret, bytes(""), "birth rejected; revert data");
        assertTrue(born.ok, "birth");
        assertEq(stateWord(), withCommitment(ANCHORED, h.c), "state after birth");
        expectNoChecksNoVerifier();
        spendRejected(stepWire(j, SPEND_STEP), errBadState(), "pqSpend before MIGRA");
    }

    function test_PQSPEND_1_BadState_lockOn_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeState(k.st | LOCK);
        expectNoChecksNoVerifier();
        spendRejected(k.wire, errBadState(), "LOCK on");
    }

    /// @notice With UPGRADED written by the test and no admissible update module A (MODULE_SLOT zero), the dispatch
    /// of spec §8.1 point 3 (r.3311) answers NoModule() on SEL_PQ_SPEND, before the guards of the base body.
    function test_PQSPEND_1_NoModule_upgradedOn_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeState(k.st | UPGRADED);
        expectNoChecksNoVerifier();
        spendRejected(k.wire, errNoModule(), "UPGRADED on, A null");
        writeState(k.st | UPGRADED | LOCK);
        spendRejected(k.wire, errNoModule(), "UPGRADED and LOCK on, A null");
        writeState(k.st | UPGRADED);
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(address(0xBEEF))) | (uint256(1) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), keccak256("code"));
        spendRejected(k.wire, errNoModule(), "UPGRADED on, A without code");
        vm.etch(address(0xBEEF), hex"00");
        vm.store(acct, bytes32(MODULE_HASH_SLOT), keccak256("wrong"));
        spendRejected(k.wire, errNoModule(), "UPGRADED on, A wrong codehash");
    }

    /// @notice Spec §8.1 forwards an admitted A the original bytes before any base LOCK guard.
    function test_PQSPEND_1_upgradedForwardsToAdmissibleA_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        address moduleA = address(new PqSpendUpgradeEcho());
        syntheticModule(moduleA, 1, moduleA.codehash);
        writeState(k.st | UPGRADED | LOCK);
        bytes32[5] memory before = fiveSlots(acct);
        expectNoChecksNoVerifier();
        vm.expectCall(moduleA, k.wire, uint64(1));
        Delivery memory r = accepts(k.wire, 0, "upgraded forwarding");
        assertEq(r.ret, abi.encode(acct, world.sender, keccak256(k.wire)), "result from A in the account frame");
        assertFiveSlots(before, "upgraded forwarding");
        assertEq(r.logs.length, 0, "forwarding emitted no log");
    }

    function test_PQSPEND_1_BadState_anchoredOff_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeState(k.st & ~ANCHORED);
        expectNoChecksNoVerifier();
        spendRejected(k.wire, errBadState(), "ANCHORED off");
    }

    /// @notice A clone created through Nick and never initialized (state 0): BadState.
    function test_PQSPEND_1_BadState_uninitializedClone() public {
        Json memory j = load(V5_CALLS0);
        installAccount(j, birthOpening(j).c);
        expectNoChecksNoVerifier();
        spendRejected(stepWire(j, SPEND_STEP), errBadState(), "state 0");
    }

    // ------------------------------------------------------------------------ group 1, step 2: grammar

    function test_PQSPEND_2_BadEncoding_trailingByte() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        spendRejected(bytes.concat(k.wire, hex"00"), errBadEncoding(), "one byte after the end");
    }

    function test_PQSPEND_2_BadEncoding_lastByteMissing() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        expectVerifierCalls(0);
        spendRejected(truncate(k.wire, k.wire.length - 1), errBadEncoding(), "last byte missing");
    }

    // ---------------------------------------------------------------------- group 1, step 3: expiry

    /// @notice Zero expiry is Expired after exact parsing: spec §5.6, table of the elements («validUntil: ≠0,
    /// altrimenti Expired»), port 3 (grammar to the exact end, then validUntil ≠ 0 and TIMESTAMP ≤ validUntil, Expired)
    /// and §7.8 pqSpend (require end == calldatasize, then require validUntil != 0... else Expired).
    function test_PQSPEND_3_Expired_validUntilZero() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        spendRejected(splice(k.wire, 4, new bytes(5)), errExpired(), "validUntil 0");
    }

    /// @notice The zero expiry is checked before the anchor (spec §5.6 port 3, §7.8): pair (3, 4).
    function test_PQSPEND_3x4_Expired_validUntilZeroAndWrongRoot_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeRoot(bytes32(0));
        expectVerifierCalls(0);
        spendRejected(k.wire, errBadConfig(), "only the anchor is wrong");
        spendRejected(splice(k.wire, 4, new bytes(5)), errExpired(), "zero expiry and wrong anchor");
    }

    /// @notice The grammar comes before the zero expiry (spec §5.6 port 3, §7.8): pair (2, 3) with validUntil = 0.
    function test_PQSPEND_2x3_BadEncoding_trailingByteAndValidUntilZero() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        bytes memory zero = splice(k.wire, 4, new bytes(5));
        spendRejected(bytes.concat(zero, hex"00"), errBadEncoding(), "(2 tail, 3 zero expiry)");
        spendRejected(truncate(zero, zero.length - 1), errBadEncoding(), "(2 cut, 3 zero expiry)");
    }

    function test_PQSPEND_3_Expired_afterValidUntil() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        vm.warp(k.validUntil + 1);
        expectVerifierCalls(0);
        spendRejected(k.wire, errExpired(), "TIMESTAMP = validUntil + 1");
    }

    /// @notice TIMESTAMP = validUntil is admitted (spec §7.8: block.timestamp <= validUntil).
    function test_PQSPEND_3_success_atValidUntil() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        vm.warp(k.validUntil);
        spendAccepted(k, "TIMESTAMP = validUntil");
    }

    /// @notice Mutating validUntil while keeping block.timestamp <= validUntil ⇒ BadAuth (spec §5.7).
    function test_PQSPEND_6_BadAuth_validUntilChanged() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        bytes memory wire = splice(k.wire, 4, abi.encodePacked(uint40(k.validUntil + 1)));
        spendRejected(wire, errBadAuth(), "validUntil + 1");
        assertTrue(k.validUntil < type(uint40).max, "setup: the signed expiry is below the end of its domain");
        wire = splice(k.wire, 4, abi.encodePacked(type(uint40).max));
        assertTrue(grammatical(wire), "validUntil 2^40 - 1 is grammatical");
        spendRejected(wire, errBadAuth(), "validUntil 2^40 - 1, not signed");
    }

    /// @notice Non-zero updateNonce (at uint16 max) and non-zero PUBLISHED_SLOT do not block or corrupt pqSpend.
    function test_PQSPEND_5_success_maxUpdateNonceAndPublishedPreserved_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        k.st |= uint256(0xffff) << 40;
        writeState(k.st);
        vm.store(acct, bytes32(PUBLISHED_SLOT), bytes32((uint256(1) << 48) | (uint256(0xffff) << 32) | 1));
        spendAccepted(k, "updateNonce max and PUBLISHED_SLOT set");
    }

    /// @notice The module slots that MIGRA with a module writes (spec §6.4: (module, 1) and its code hash) stay
    /// unchanged by pqSpend, which writes only STATE_SLOT (spec §5.5); pqSpend does not read the module (spec §7.8).
    /// Synthetic: the slots are written by the test as after MIGRA with a module.
    function test_PQSPEND_5_success_moduleSlotsPreserved_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        syntheticModule(address(0xA11CE), 1, keccak256("code of the PQ scheme"));
        spendAccepted(k, "module slots set");
    }

    // ------------------------------------------------------------------------ group 1, step 4: root

    /// @notice A canonical opening of another root (epoch + 1, same fingerprints) ⇒ BadConfig.
    function test_PQSPEND_4_BadConfig_openingOfAnotherRoot() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        (uint32 epoch, bytes32[4] memory ids) = openingIds(k.wire);
        expectVerifierCalls(0);
        spendRejected(withOpening(k.wire, epoch + 1, ids), errBadConfig(), "opening of another root");
        bytes32[4] memory flipped = ids;
        flipped[3] ^= bytes32(uint256(1));
        spendRejected(withOpening(k.wire, epoch, flipped), errBadConfig(), "keyId[3] bit flipped");
        bytes32[4] memory none;
        spendRejected(withOpening(k.wire, 0, none), errBadConfig(), "canonical null opening on a non-zero anchor");
    }

    function test_PQSPEND_4_BadConfig_anchorOfAnotherRoot_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeRoot(keccak256("another anchor"));
        expectVerifierCalls(0);
        spendRejected(k.wire, errBadConfig(), "anchor of another root");
    }

    /// @notice Anchor zero and the canonical null opening (whose root is 0, spec §5.3): equal but null ⇒ BadConfig.
    function test_PQSPEND_4_BadConfig_nullRootAndNullOpening_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeRoot(bytes32(0));
        bytes32[4] memory none;
        expectVerifierCalls(0);
        spendRejected(withOpening(k.wire, 0, none), errBadConfig(), "null root");
    }

    // ------------------------------------------------------------------------ group 1, step 5: nonce

    /// @notice nonce = 2^40 - 1 with the pair signed on the exact digest at that nonce ⇒ Overflow.
    function test_PQSPEND_5_Overflow_nonceMax_synthetic() public {
        Case memory k = installPostMigra(V13_NONCE, 1, NONCE_MAX);
        expectVerifierCalls(0);
        spendRejected(k.wire, errOverflow(), "nonce 2^40 - 1");
    }

    /// @notice From the declared pre-state at 2^40 - 2: the spend at 2^40 - 2 succeeds, the next one at 2^40 - 1
    /// gives Overflow.
    function test_PQSPEND_5_successThenOverflow_nonceLimit_synthetic() public {
        Case memory k = installPostMigra(V13_NONCE, 0, NONCE_MAX - 1);
        spendAccepted(k, "nonce 2^40 - 2");
        assertEq(stateWord() & NONCE_MAX, NONCE_MAX, "nonce reached 2^40 - 1");
        bytes memory next = stepWire(load(V13_NONCE), 1);
        spendRejected(next, errOverflow(), "nonce 2^40 - 1 after the last spend");
    }

    // ---------------------------------------------------------------------- group 1, step 6: PqPair

    /// @notice a > b: condition (1) false ⇒ BadAuth, zero calls to the verifier (spec §6.2, r.2302).
    function test_PQSPEND_6_BadAuth_legsReversed_noVerifierCall() public {
        Case memory k = installPostMigra(V2_M2_REVERSE, SPEND_STEP, 0);
        assertEq(uint8(k.wire[LEG_A]), 1, "first leg index");
        assertEq(uint8(k.wire[LEG_B]), 0, "second leg index");
        expectVerifierCalls(0);
        spendRejected(k.wire, errBadAuth(), "legs reversed");
    }

    function test_PQSPEND_6_BadAuth_firstLegRepeated_noVerifierCall() public {
        Case memory k = installPostMigra(V2_M2_REPEAT_A, SPEND_STEP, 0);
        assertEq(uint8(k.wire[LEG_A]), uint8(k.wire[LEG_B]), "a = b");
        expectVerifierCalls(0);
        spendRejected(k.wire, errBadAuth(), "first leg repeated");
    }

    function test_PQSPEND_6_BadAuth_secondLegRepeated_noVerifierCall() public {
        Case memory k = installPostMigra(V2_M2_REPEAT_B, SPEND_STEP, 0);
        assertEq(uint8(k.wire[LEG_A]), uint8(k.wire[LEG_B]), "a = b");
        expectVerifierCalls(0);
        spendRejected(k.wire, errBadAuth(), "second leg repeated");
    }

    /// @notice Condition (2): the second leg on a null fingerprint (positions 2 and 3 are null in this account).
    function test_PQSPEND_6_BadAuth_legOnNullFingerprint_noVerifierCall() public {
        Case memory k = installPostMigra(V1_M2, SPEND_STEP, 0);
        (, bytes32[4] memory ids) = openingIds(k.wire);
        assertEq(ids[2], bytes32(0), "position 2 null");
        assertEq(ids[3], bytes32(0), "position 3 null");
        expectVerifierCalls(0);
        spendRejected(setByte(k.wire, LEG_B, 2), errBadAuth(), "second leg on null position 2");
        spendRejected(setByte(k.wire, LEG_B, 3), errBadAuth(), "second leg on null position 3");
        spendRejected(setByte(setByte(k.wire, LEG_A, 2), LEG_B, 3), errBadAuth(), "first leg on null position 2");
    }

    /// @notice Condition (4): keccak256(pk) differs from the fingerprint of the leg's position.
    function test_PQSPEND_6_BadAuth_keyNotItsFingerprint_noVerifierCall() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        spendRejected(flip(k.wire, LEG_B + 1, 0x01), errBadAuth(), "second key changed");
        spendRejected(flip(k.wire, LEG_A + 32, 0x80), errBadAuth(), "first key changed");
        spendRejected(setByte(k.wire, LEG_B, 2), errBadAuth(), "second leg on another non-null position");
    }

    /// @notice Condition (3) (V-11 [k,k,l,0]): an anchor written by the test with a repeated fingerprint, legs 0 and 1
    /// carrying the same key; every other condition holds ⇒ BadAuth, zero calls to the verifier.
    function test_PQSPEND_6_BadAuth_equalFingerprints_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        spendRejected(equalFingerprintWire(k), errBadAuth(), "two positions with the same fingerprint");
    }

    function equalFingerprintWire(Case memory k) internal returns (bytes memory wire) {
        (, bytes32[4] memory ids) = openingIds(k.wire);
        bytes32[4] memory twin = [ids[0], ids[0], ids[1], bytes32(0)];
        writeRoot(GlauxRef.pqRoot(1, twin));
        wire = withOpening(k.wire, 1, twin);
        bytes memory legB = slice(wire, LEG_A, LEG_A + 7889);
        legB[0] = 0x01;
        wire = splice(wire, LEG_B, legB);
        assertTrue(grammatical(wire), "the twin wire is grammatical");
        assertEq(keccak256(slice(wire, LEG_B + 1, LEG_B + 33)), ids[0], "second key opens position 1");
    }

    /// @notice Spec §6.2 r.2302-2303 (precedence of authentication): with a condition (1)-(4) false the verifier is
    /// never called, so a verifier that is absent or failing changes nothing: BadAuth.
    function test_PQSPEND_6_BadAuth_falseConditionWithVerifierDown_noVerifierCall() public {
        Case memory k = installPostMigra(V2_M2_REVERSE, SPEND_STEP, 0);
        expectVerifierCalls(0);
        removeVerifier();
        spendRejected(k.wire, errBadAuth(), "legs reversed, verifier absent");
        installVerifier(address(new PqbRevertingVerifier()));
        spendRejected(k.wire, errBadAuth(), "legs reversed, verifier reverting");
    }

    function test_PQSPEND_6_BadAuth_nullFingerprintWithVerifierDown() public {
        Case memory k = installPostMigra(V1_M2, SPEND_STEP, 0);
        (, bytes32[4] memory ids) = openingIds(k.wire);
        assertEq(ids[2], bytes32(0), "position 2 null");
        expectVerifierCalls(0);
        installVerifier(address(new PqbRevertingVerifier()));
        spendRejected(setByte(k.wire, LEG_B, 2), errBadAuth(), "condition 2 with verifier down");
    }

    function test_PQSPEND_6_BadAuth_equalFingerprintsWithVerifierDown_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        installVerifier(address(new PqbRevertingVerifier()));
        spendRejected(equalFingerprintWire(k), errBadAuth(), "condition 3 with verifier down");
    }

    function test_PQSPEND_6_BadAuth_mismatchedFingerprintWithVerifierDown() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        expectVerifierCalls(0);
        installVerifier(address(new PqbRevertingVerifier()));
        spendRejected(flip(k.wire, LEG_B + 1, 0x01), errBadAuth(), "condition 4 with verifier down");
    }

    /// @notice Condition (5): one false signature, the other leg intact (one invalid signature per case) ⇒ BadAuth.
    function test_PQSPEND_6_BadAuth_oneFalseSignature() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        spendRejected(flip(k.wire, LEG_B + 33 + 4000, 0x01), errBadAuth(), "second signature altered");
        spendRejected(flip(k.wire, LEG_A + 33 + 17, 0x40), errBadAuth(), "first signature altered");
    }

    /// @notice Real SLH-DSA pair from another family (step 1 SEL_MIGRA of the same account) presented to pqSpend ⇒ BadAuth.
    function test_PQSPEND_6_BadAuth_crossDomainMigraPair() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        bytes memory migra = stepWire(load(V5_CALLS0), 1);
        bytes memory migraPair = slice(migra, migra.length - 15_778, migra.length);
        bytes memory wire = splice(k.wire, LEG_A, migraPair);
        assertTrue(grammatical(wire), "cross-domain wire is grammatical");
        spendRejected(wire, errBadAuth(), "MIGRA pair presented to pqSpend");
    }

    /// @notice Verifier exhausting its subframe gas (OOG / INVALID) with (1)-(4) true ⇒ BadState.
    function test_PQSPEND_6_BadState_verifierOog() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        installVerifier(address(new PqSpendOogVerifier()));
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(1));
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(1));
        spendRejected(k.wire, errBadState(), "verifier OOG");
    }

    /// @notice With (1)-(4) true, an infrastructural failure of the verifier is BadState (spec §6.2, r.2322-2323).
    function test_PQSPEND_6_BadState_verifierDownWithTrueConditions() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(4));
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(4));
        removeVerifier();
        rejectVerifierFailure(k, "verifier without code");
        installVerifier(address(new PqbRevertingVerifier()));
        rejectVerifierFailure(k, "verifier reverting");
        installVerifier(address(new PqbWordVerifier(2)));
        rejectVerifierFailure(k, "verifier answering 2");
        installVerifier(address(new PqbSizedVerifier(31)));
        rejectVerifierFailure(k, "verifier answering 31 bytes");
    }

    function test_PQSPEND_6_BadState_secondLegVerifierReverts() public {
        assertSecondLegFailure(true);
    }

    function test_PQSPEND_6_BadState_secondLegVerifierReturnsMaxWord() public {
        assertSecondLegFailure(false);
    }

    /// @dev The first leg gets 1, then the second fails (spec §6.2). Calldata in the trace also fixes the order.
    function assertSecondLegFailure(bool revertSecond) internal {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        bytes32 first = bytes32(slice(k.wire, LEG_A + 1, LEG_A + 33));
        bytes32 second = bytes32(slice(k.wire, LEG_B + 1, LEG_B + 33));
        assertNotEq(first, second, "two different keys");
        installVerifier(address(new PqSpendSecondLegVerifier(first, second, revertSecond)));
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(1));
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(2));

        vm.startStateDiffRecording();
        spendRejected(k.wire, errBadState(), "second verification failed");
        Vm.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertStaticCalls(trace, CHECKS_ADDR, 1);
        assertStaticCalls(trace, SLH_VERIFIER_ADDR, 2);
        bytes32 digest = digestOf(k);
        uint256 seen;
        for (uint256 i = 0; i < trace.length; i++) {
            if (trace[i].kind != VmSafe.AccountAccessKind.StaticCall || trace[i].account != SLH_VERIFIER_ADDR) {
                continue;
            }
            uint256 leg = seen == 0 ? LEG_A : LEG_B;
            assertEq(keccak256(trace[i].data), keccak256(verifierCall(k.wire, leg, digest)), "leg order and digest");
            seen++;
        }
    }

    function rejectVerifierFailure(Case memory k, string memory label) internal {
        vm.startStateDiffRecording();
        spendRejected(k.wire, errBadState(), label);
        Vm.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertStaticCalls(trace, CHECKS_ADDR, 1);
        assertStaticCalls(trace, SLH_VERIFIER_ADDR, 1);
    }

    // ------------------------------------------------------------------ group 1, step 7: the call gas guard

    /// @notice One step below the least gas that succeeds, the guard of spec §7.1 (runCalls) refuses before the
    /// CALL: BadState, the target is never entered. At that least gas the child receives at least minCallGas.
    function test_PQSPEND_7_BadState_callGasBelowThreshold() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        placeGasProbe(TARGET);
        uint256 t = minimalGas(k.wire, 1_000_000, 16_000_000, "calls1");
        bytes32[5] memory before = fiveSlots(acct);
        uint256 snap = vm.snapshotState();
        Delivery memory r = deliverGas(k.wire, 0, t);
        acceptedAfter(k, r, before, "at the least gas");
        uint256[] memory entries = probeEntries();
        assertEq(entries.length, 1, "the target entered once");
        assertGe(entries[0], 120_000, "the child receives at least minCallGas");
        vm.revertToState(snap);
        vm.expectCall(TARGET, bytes(""), uint64(0));
        r = deliverGas(k.wire, 0, t - 1);
        assertFalse(r.ok, "one gas below: accepted");
        assertEq(r.ret, errBadState(), "one gas below: revert data");
        assertFiveSlots(before, "one gas below");
    }

    // --------------------------------------------------------------------- group 2: pairs of defects

    function test_PQSPEND_1x2_BadState_modePqOffAndTrailingByte_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        writeState(k.st & ~MODE_PQ);
        expectNoChecksNoVerifier();
        spendRejected(bytes.concat(k.wire, hex"00"), errBadState(), "(1,2)");
    }

    function test_PQSPEND_2x3_BadEncoding_trailingByteAndExpired() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        vm.warp(k.validUntil + 1);
        expectVerifierCalls(0);
        spendRejected(bytes.concat(k.wire, hex"00"), errBadEncoding(), "(2 tail, 3 expired)");
    }

    function test_PQSPEND_3x4_Expired_expiredAndOtherRoot() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        (uint32 epoch, bytes32[4] memory ids) = openingIds(k.wire);
        vm.warp(k.validUntil + 1);
        expectVerifierCalls(0);
        spendRejected(withOpening(k.wire, epoch + 1, ids), errExpired(), "(3,4)");
    }

    function test_PQSPEND_4x5_BadConfig_otherRootAndNonceMax_synthetic() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        (uint32 epoch, bytes32[4] memory ids) = openingIds(k.wire);
        writeState(postMigraWord(k.c, NONCE_MAX));
        expectVerifierCalls(0);
        spendRejected(withOpening(k.wire, epoch + 1, ids), errBadConfig(), "(4,5)");
    }

    function test_PQSPEND_5x6_Overflow_nonceMaxAndLegsReversed_synthetic() public {
        Case memory k = installPostMigra(V2_M2_REVERSE, SPEND_STEP, NONCE_MAX);
        expectVerifierCalls(0);
        spendRejected(k.wire, errOverflow(), "(5,6)");
    }

    /// @notice A false signature and a gas limit one below the least gas of the valid wire: authentication fails
    /// first, BadAuth, the target never entered.
    function test_PQSPEND_6x7_BadAuth_falseSignatureAndCallGasBelowThreshold() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        placeGasProbe(TARGET);
        uint256 t = minimalGas(k.wire, 1_000_000, 16_000_000, "calls1");
        bytes32[5] memory before = fiveSlots(acct);
        vm.expectCall(TARGET, bytes(""), uint64(0));
        Delivery memory r = deliverGas(flip(k.wire, LEG_B + 33 + 4000, 0x01), 0, t - 1);
        assertFalse(r.ok, "(6,7): accepted");
        assertEq(r.ret, errBadAuth(), "(6,7): revert data");
        assertFiveSlots(before, "(6,7)");
    }
}
