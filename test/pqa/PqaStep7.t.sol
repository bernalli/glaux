// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {EPqSig} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {RevertingSlhVerifier, NonCanonicalSlhVerifier, WideSlhVerifier} from "../config/InitReserveFixture.sol";
import {PqaKit, PqCase, PqNegative} from "./PqaKit.sol";
import {
    PqaEmptyReturnBackend,
    PqaShortBackend,
    PqaLongBackend,
    PqaMaxWordBackend,
    PqaDirtyWordBackend,
    PqaRevertWithOneBackend,
    PqaBurnBackend,
    PqaRejectAllBackend,
    PqaAcceptAllBackend
} from "./PqaBackends.sol";

/// @notice The error map of step 7 of initialize, the possession proofs of the fingerprints.
/// @dev Spec §5.8, lines 1470-1474 and pseudocode lines 1503-1507:
///   keccak256(pk) != keyId[j]                                              -> BadAuth
///   SLH signature not valid on the possession digest (pure, empty context) -> BadAuth
///   backend absent, reverting, answer not 32 bytes or not the word 1       -> BadState, never a success
///   gas of the whole transaction exhausted                                 -> failure, no effect
/// Per fingerprint, in increasing position: the key check, then the signature check (lines 1504-1507). §7.10, lines
/// 2451-2452 (false proofs BadAuth, PQ backend infrastructure BadState); §11.2 V-17 (lines 3202-3204); §11.3 T3
/// and T4 (lines 3447-3462). Every negative starts from a birth that succeeds with the real verifier (the control,
/// run first) and changes one thing; every rejection is checked on the native path and on the direct path, with
/// value 0 and value > 0, for the exact error, unchanged slots, code and balances, and no log.
contract PqaStep7Test is PqaKit {
    // SLH-DSA-SHA2-128s signature layout (FIPS 205, table 2): R(16) || FORS: 14 x (secret 16 + 12 nodes) ||
    // 7 layers x (WOTS: 35 chains x 16 + 9 authentication nodes x 16).
    uint256 private constant FORS_AT = 16;
    uint256 private constant FORS_TREE = 208;
    uint256 private constant HT_AT = 2928;
    uint256 private constant HT_LAYER = 704;
    uint256 private constant WOTS_LEN = 560;
    /// @dev Gas given to a birth whose backend burns all it receives.
    uint256 private constant BURN_CALL_GAS = 20_000_000;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    // =========================================================================================================
    // keccak256(pk) = keyId
    // =========================================================================================================

    /// @notice A proof whose pk differs from the committed key in one bit is BadAuth (spec line 1505), wherever the
    /// bit is.
    function test_step7_pkBitFlip_badAuth() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "pk flip");
        uint8[4] memory at = [0, 13, 30, 31];
        for (uint256 i = 0; i < at.length; i++) {
            EPqSig[] memory pq = pqSigs(v, false);
            pq[0].pk = pq[0].pk ^ bytes32(uint256(1) << (8 * (31 - at[i]) + (i % 8)));
            setPq(b, pq);
            expectBirthRejected(b, errBadAuth(), string.concat("pk flip byte ", vm.toString(at[i])));
        }
    }

    /// @notice Another key with its own valid signature on the same possession digest is BadAuth. The verifier
    /// accepts that (pk, digest, signature) triple, so only the key check of the account can refuse it.
    function test_step7_strangerKeyWithValidSignature_badAuth() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "stranger");
        PqNegative memory x = negativeOf(loadNegatives("pqa-negatives-n3-mask0001.json"), "stranger");
        assertTrue(slhAccepts(x.pk, "", v.pq[0].digest, x.sig), "setup: the stranger's signature is valid");
        assertTrue(keccak256(abi.encodePacked(x.pk)) != v.keyIds[0], "setup: the stranger is not the committed key");

        EPqSig[] memory pq = pqSigs(v, false);
        pq[0].pk = x.pk;
        pq[0].sig = x.sig;
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "stranger key and signature");

        // The committed key with the stranger's signature fails the signature check instead.
        pq = pqSigs(v, false);
        pq[0].sig = x.sig;
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "committed key, stranger signature");
    }

    /// @notice The key check comes before the signature check (spec lines 1505 and 1507): a wrong pk is BadAuth
    /// whatever the backend does, absent, reverting or accepting everything.
    function test_step7_pkMismatch_precedesBackend_badAuth() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = pqBirth(v, true);
        controlBorn(b, "pk before backend");
        EPqSig[] memory pq = pqSigs(v, true);
        pq[0].pk = pq[0].pk ^ bytes32(uint256(1));
        setPq(b, pq);

        vm.etch(SLH_VERIFIER_ADDR, "");
        expectBirthRejected(b, errBadAuth(), "wrong pk, backend absent");
        installBackend(address(new RevertingSlhVerifier()));
        expectBirthRejected(b, errBadAuth(), "wrong pk, backend reverting");
        installBackend(address(new PqaAcceptAllBackend()));
        expectBirthRejected(b, errBadAuth(), "wrong pk, backend accepting everything");
    }

    /// @notice With two fingerprints: a wrong pk on the second proof only, and the two keys exchanged between the
    /// proofs (each proof then carries the key of the other position), are BadAuth.
    function test_step7_twoProofs_wrongKeyOnOne_badAuth() public {
        PqCase memory v = loadCase("n4-mask0101");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "two proofs");

        EPqSig[] memory pq = pqSigs(v, false);
        pq[1].pk = pq[1].pk ^ bytes32(uint256(1) << 255);
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "second pk wrong");

        pq = pqSigs(v, false);
        (pq[0].pk, pq[1].pk) = (pq[1].pk, pq[0].pk);
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "keys exchanged");

        pq = pqSigs(v, false);
        (pq[0].pk, pq[1].pk) = (pq[1].pk, pq[0].pk);
        (pq[0].sig, pq[1].sig) = (pq[1].sig, pq[0].sig);
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "keys and signatures exchanged");
    }

    // =========================================================================================================
    // SLH signature on the possession digest
    // =========================================================================================================

    /// @notice One flipped bit in any part of the signature is BadAuth: the randomizer, a FORS secret and a FORS
    /// node, and in each of the 7 hypertree layers a WOTS chain value and an authentication node.
    function test_step7_signatureBitFlip_everyRegion_badAuth() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "signature regions");
        uint256[] memory at = _regionOffsets();
        for (uint256 i = 0; i < at.length; i++) {
            EPqSig[] memory pq = pqSigs(v, i % 2 == 0);
            pq[0].sig = flipBit(pq[0].sig, at[i], uint8(i % 8));
            setPq(b, pq);
            expectDirectRejected(b, errBadAuth(), string.concat("signature byte ", vm.toString(at[i])));
        }
        assertEq(stateOf(b.acct), 0, "clone still at state zero");
    }

    function _regionOffsets() private pure returns (uint256[] memory at) {
        at = new uint256[](5 + 4 * 7);
        at[0] = 0;
        at[1] = 15;
        at[2] = FORS_AT;
        at[3] = FORS_AT + 16;
        at[4] = HT_AT - 1;
        for (uint256 layer = 0; layer < 7; layer++) {
            uint256 base = HT_AT + HT_LAYER * layer;
            at[5 + 4 * layer] = base;
            at[6 + 4 * layer] = base + WOTS_LEN - 1;
            at[7 + 4 * layer] = base + WOTS_LEN;
            at[8 + 4 * layer] = base + HT_LAYER - 1;
        }
        assert(at[at.length - 1] == SLH_SIG_LENGTH - 1);
    }

    /// @notice Signatures of the committed key in another domain are BadAuth, each transported as a well-formed
    /// PqSig (spec V-17, lines 3202-3204; T3 and T4): a non-empty context, the pre-hash modes, the bare struct hash
    /// without the account wrap, the possession family with another position, another commitment, another account or
    /// another subject, and the families PQRESERVEKEY, PQCERTKEY, PQCERT, MIGRA, PQSPEND and PQMODULE.
    function test_V17_V19_step7_wrongDomainSignatures_badAuth() public {
        _wrongDomain("n3-mask0001", "pqa-negatives-n3-mask0001.json", 0, 15);
    }

    /// @notice The same on the second proof of a birth with two fingerprints: the first proof stays valid.
    function test_V17_V19_step7_wrongDomainOnSecondProof_badAuth() public {
        _wrongDomain("n4-mask0101", "pqa-negatives-n4-mask0101.json", 1, 4);
    }

    /// @notice Signatures of the committed key on digests of the curve families (BIRTH with the same three fields,
    /// BIRTH of the slot, SPEND, CONFIG, MESSAGE, USEROP) are BadAuth as possession proofs (spec §5.8, line 1456;
    /// V-19, line 3216; T4, lines 3460-3461).
    /// @dev The file follows the curve digest formulas in force when it was generated; PqaVectors recomputes them.
    function test_V19_step7_curveFamilyDigests_badAuth() public {
        _wrongDomain("n3-mask0001", "pqa-cross-curve-n3-mask0001.json", 0, 6);
    }

    function _wrongDomain(string memory id, string memory file, uint256 proof, uint256 count) private {
        PqCase memory v = loadCase(id);
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, id);
        PqNegative[] memory list = loadNegatives(file);
        assertEq(list.length, count, "negative cases");
        for (uint256 i = 0; i < list.length; i++) {
            EPqSig[] memory pq = pqSigs(v, false);
            pq[proof].sig = list[i].sig;
            setPq(b, pq);
            expectBirthRejected(b, errBadAuth(), string.concat(file, " ", list[i].id));
        }
    }

    /// @notice The proofs of two positions exchanged, each under its own key: every signature is genuine, on the
    /// digest of the other position. BadAuth (spec §5.8, lines 1452-1455: the digest binds the position).
    function test_step7_signaturesExchangedBetweenPositions_badAuth() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "exchanged signatures");
        EPqSig[] memory pq = pqSigs(v, false);
        (pq[0].sig, pq[1].sig) = (pq[1].sig, pq[0].sig);
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "signatures exchanged");
    }

    /// @notice With four fingerprints, one false proof at any position refuses the whole birth (spec S-23, line
    /// 3328: one false proof prevents everything; I-09, line 3403: no partial state).
    function test_S23_step7_oneFalseProofAmongFour_badAuth() public {
        PqCase memory v = loadCase("n4-mask1111");
        BBirth memory b = pqBirth(v, true);
        controlBorn(b, "one false among four");
        for (uint256 k = 0; k < 4; k++) {
            EPqSig[] memory pq = pqSigs(v, true);
            pq[k].sig = flipBit(pq[k].sig, HT_AT + HT_LAYER * k + 3, 5);
            setPq(b, pq);
            expectBirthRejected(b, errBadAuth(), string.concat("false proof ", vm.toString(k)));
        }
    }

    /// @notice A signature valid for the same key and position in the birth of another configuration does not
    /// transfer: the deterministic proofs of one vector under the opening of another are BadAuth even where the
    /// fingerprint would be the same (here the keys differ too, so the proof is rebuilt with the committed key and
    /// the foreign signature).
    function test_step7_signatureOfAnotherBirth_badAuth() public {
        PqCase memory v = loadCase("n3-mask0001");
        PqCase memory other = loadCase("n3-mask0111");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "foreign signature");
        EPqSig[] memory pq = pqSigs(v, false);
        pq[0].sig = other.pq[0].sigDet;
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "signature of another birth");
    }

    // =========================================================================================================
    // Backend
    // =========================================================================================================

    function test_T4_step7_backendAbsent_badState() public {
        _backend(address(0), "backend absent");
    }

    function test_T4_step7_backendReverts_badState() public {
        _backend(address(new RevertingSlhVerifier()), "backend reverts");
    }

    /// @notice A revert that carries the word 1 as revert data is still a failed call.
    function test_T4_step7_backendRevertsWithWordOne_badState() public {
        _backend(address(new PqaRevertWithOneBackend()), "backend reverts with word 1");
    }

    function test_T4_step7_backendEmptyAnswer_badState() public {
        _backend(address(new PqaEmptyReturnBackend()), "backend answers nothing");
    }

    function test_T4_step7_backendShortAnswer_badState() public {
        _backend(address(new PqaShortBackend()), "backend answers 31 bytes");
    }

    function test_T4_step7_backendLongAnswer_badState() public {
        _backend(address(new PqaLongBackend()), "backend answers 33 bytes");
        _backend(address(new WideSlhVerifier()), "backend answers 64 bytes");
    }

    function test_T4_step7_backendNonCanonicalWord_badState() public {
        _backend(address(new NonCanonicalSlhVerifier()), "backend answers the word 2");
        _backend(address(new PqaMaxWordBackend()), "backend answers the maximum word");
        _backend(address(new PqaDirtyWordBackend()), "backend answers the word 0x0101");
    }

    /// @notice The backend halts and consumes all the gas it was given: the account still has gas of its own, so the
    /// failure is the infrastructure failure BadState (spec T4, line 3459: internal gas exhaustion). The calls carry
    /// a gas limit, because the halting backend burns whatever it receives.
    function test_T4_step7_backendBurnsItsGas_badState() public {
        string[2] memory ids = ["n3-mask0001", "n4-mask1011"];
        for (uint256 i = 0; i < ids.length; i++) {
            BBirth memory b = pqBirth(loadCase(ids[i]), false);
            controlBorn(b, string.concat("backend burns its gas ", ids[i]));
            installBackend(address(new PqaBurnBackend()));
            bytes memory data = entryCalldata(b.c, b.segment, "");
            vm.recordLogs();
            (bool ok, bytes memory ret) = ENTRY_ADDR.call{gas: BURN_CALL_GAS}(data);
            assertFalse(ok, "native birth accepted with a halting backend");
            assertEq(ret, errBadState(), "native birth with a halting backend: revert data");
            assertEq(b.acct.code.length, 0, "clone created");

            createClone(b.c);
            (ok, ret) = b.acct.call{gas: BURN_CALL_GAS}(initCalldata(b.segment));
            assertFalse(ok, "initialize accepted with a halting backend");
            assertEq(ret, errBadState(), "initialize with a halting backend: revert data");
            assertEq(vm.getRecordedLogs().length, 0, "log recorded");
            assertUnbornState(b.acct, ids[i]);
            installRealSlhVerifier();
        }
    }

    /// @notice The canonical answer 0 is the verdict "invalid signature": BadAuth, not BadState (spec line 1473).
    function test_step7_backendCanonicalZero_badAuth() public {
        BBirth memory b = pqBirth(loadCase("n3-mask1000"), false);
        controlBorn(b, "canonical zero");
        installBackend(address(new PqaRejectAllBackend()));
        expectBirthRejected(b, errBadAuth(), "backend answers the word 0");
    }

    /// @notice Order inside step 7 with two fingerprints and a failing backend (spec lines 1503-1507: per position,
    /// the key check and then the signature check). A wrong pk on the first proof is BadAuth; with the first proof
    /// intact the backend failure of the first position comes first, even when the second proof has a wrong pk.
    function test_step7_order_perPosition_keyThenBackend() public {
        PqCase memory v = loadCase("n4-mask0101");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "order per position");
        installBackend(address(new RevertingSlhVerifier()));

        EPqSig[] memory pq = pqSigs(v, false);
        pq[0].pk = pq[0].pk ^ bytes32(uint256(2));
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "first pk wrong, backend reverting");

        pq = pqSigs(v, false);
        pq[1].pk = pq[1].pk ^ bytes32(uint256(2));
        setPq(b, pq);
        expectBirthRejected(b, errBadState(), "second pk wrong, backend reverting");
    }

    /// @dev The birth of two vectors (m = 1 and m = 3) with `model` at the verifier address (no code when `model` is
    /// zero) is BadState, after the control with the real verifier.
    function _backend(address model, string memory label) private {
        string[2] memory ids = ["n3-mask0001", "n4-mask1011"];
        for (uint256 i = 0; i < ids.length; i++) {
            BBirth memory b = pqBirth(loadCase(ids[i]), i == 1);
            controlBorn(b, string.concat(label, " ", ids[i]));
            if (model == address(0)) vm.etch(SLH_VERIFIER_ADDR, "");
            else installBackend(model);
            expectBirthRejected(b, errBadState(), string.concat(label, " ", ids[i]));
            installRealSlhVerifier();
        }
    }

    // =========================================================================================================
    // Gas of the whole transaction
    // =========================================================================================================

    /// @notice With less gas than the possession proofs need, the native birth fails and leaves nothing: no code,
    /// no anchor, no root, no log (spec line 1474; T4, line 3459: total gas exhaustion; no error enables the anchor).
    /// The failure carries either no data or BadState, never BadAuth and never a success.
    /// @dev The gas of the complete birth and the gas spent before the first verification (the same birth with a
    /// reverting backend) are measured first; three limits between them are tried.
    function test_T4_step7_transactionOutOfGas_noEffect() public {
        _outOfGas("n3-mask0001");
        _outOfGas("n4-mask0101");
    }

    function _outOfGas(string memory id) private {
        BBirth memory b = pqBirth(loadCase(id), false);
        bytes memory data = entryCalldata(b.c, b.segment, "");

        uint256 snapshot = vm.snapshotState();
        uint256 before = gasleft();
        (bool ok, bytes memory answer) = ENTRY_ADDR.call(data);
        uint256 full = before - gasleft();
        if (!ok) assertEq(answer, bytes(""), string.concat(id, ": control birth with ample gas, revert data"));
        assertTrue(ok, string.concat(id, ": control birth with ample gas"));
        assertBornState(b, id);
        assertTrue(vm.revertToState(snapshot), "snapshot restore");

        snapshot = vm.snapshotState();
        installBackend(address(new RevertingSlhVerifier()));
        before = gasleft();
        (ok,) = ENTRY_ADDR.call(data);
        uint256 untilProofs = before - gasleft();
        assertFalse(ok, "setup: reverting backend");
        assertTrue(vm.revertToState(snapshot), "snapshot restore");
        assertGt(full, untilProofs + 400_000, "setup: the proofs dominate the gas");

        uint256[3] memory limits = [untilProofs + 60_000, (untilProofs + full) / 2, full - full / 8];
        for (uint256 i = 0; i < limits.length; i++) {
            vm.recordLogs();
            bytes memory ret;
            (ok, ret) = ENTRY_ADDR.call{gas: limits[i]}(data);
            assertFalse(ok, string.concat(id, ": birth succeeded below its gas"));
            assertTrue(ret.length == 0 || keccak256(ret) == keccak256(errBadState()), "revert data of an OOG birth");
            assertEq(vm.getRecordedLogs().length, 0, "log recorded");
            assertEq(b.acct.code.length, 0, "clone created by a failed birth");
            assertUnbornState(b.acct, id);
        }
    }
}
