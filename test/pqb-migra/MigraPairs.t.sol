// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 12 real SLH verifications per test (births included); none in setUp.
// Pairs of defects of SEL_MIGRA (plan §1.2-bis, row MIGRA, and the pairs of a certificate at the head of a
// MIGRA): a defect at step x and a defect at a later step y give the error of x. No pre-scan of the batch: an
// authentication failure is not overtaken by a later grammar defect, and BadAuth does not overtake an earlier
// error (spec §6.2). Each pair is built from a real vector of the pinned corpus.

import {MigraBench} from "./MigraBench.sol";
import {PqbWorld, Cert} from "../pq/PqbKit.sol";

contract MigraPairsTest is MigraBench {
    /// @dev (1, 2): state guard and k out of domain: BadState. Then the paired positive. SLH: 4.
    function test_MIGRA_pair_1_2_BadState() public {
        (PqbWorld memory w, bytes[] memory data) = readVector(A_K0);
        boot(w, data[0]);
        bytes memory good = migraOf(data);
        rejectsUnverified(setByte(good, 4, 5), badState(), "(1,2): ANCHORED off and k = 5");
        rejectsUnverified(abi.encodePacked(SEL_MIGRA), badState(), "(1,2): ANCHORED off and k missing");
        assertTrue(deliver(data[0], 0).ok, "setup: birth");
        uint256 snap = vm.snapshotState();
        syntheticState(stateWord() | MODE_PQ);
        rejectsUnverified(setByte(good, 4, 255), badState(), "(1,2): MODE_PQ on (synthetic) and k = 255");
        vm.revertToState(snap);
        migrates(good, "paired positive");
    }

    /// @dev (2, 3): k out of domain and a defect in the first certificate: BadEncoding. SLH: 2 + 4 (paired positive).
    function test_MIGRA_pair_2_3_BadEncoding() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        rejectsUnverified(setByte(withOpening(good, c.at, 0, c.oldIds), 4, 5), badEncoding(), "(2,3): k 5, epoch 0");
        rejectsUnverified(
            setByte(withOpening(good, c.at, c.epoch + 1, c.oldIds), 4, 255), badEncoding(), "(2,3): k 255, root"
        );
        rejectsUnverified(setByte(swapLegs(good, c.pairAt), 4, 6), badEncoding(), "(2,3): k 6, legs exchanged");
        migrates(good, "paired positive");
    }

    /// @dev (3e of a certificate, bytes after the end): the authentication of the certificate decides. SLH: 2 + 2 + 4
    /// (paired positive).
    function test_MIGRA_pair_3e_5_BadAuth() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        rejectsUnverified(
            bytes.concat(swapLegs(good, c.pairAt), hex"00"), badAuth(), "(3e,5): legs exchanged, one byte more"
        );
        rejects(
            bytes.concat(withFalseSignature(good, c.pairAt + LEG), hex"00"),
            0,
            badAuth(),
            "(3e,5): false signature, one byte more"
        );
        migrates(good, "paired positive");
    }

    /// @dev (3b, 3g grammar), (3e structural, 3g grammar), (3e false signature, 3g truncated): the certificate
    /// with one new fingerprint (account B). SLH: 4 + 2 + 5 (paired positive).
    function test_MIGRA_pair_3b3e_3g_certificateBeforeItsProofs() public {
        bytes memory good = migraOf(born(bVector(1, 1, true)));
        Cert memory c = parseMigra(good).certs[0];
        uint8 j = uint8(good[c.proofsAt]);
        bytes memory badIndex = setByte(good, c.proofsAt, (j + 1) % 4);
        rejectsUnverified(withOpening(badIndex, c.at, c.epoch + 1, c.oldIds), badConfig(), "(3b,3g): root, index");
        rejectsUnverified(swapLegs(badIndex, c.pairAt), badAuth(), "(3e,3g): legs exchanged, index");
        rejects(
            truncate(withFalseSignature(good, c.pairAt + LEG), c.proofsAt + 40),
            0,
            badAuth(),
            "(3e,3g): false signature, proof cut"
        );
        migrates(good, "paired positive");
    }

    /// @dev (3g, 4): a defect of the new-fingerprint proof and a final opening on another root: the proof decides.
    /// SLH: 4 + 2 + 3.
    function test_MIGRA_pair_3g_4() public {
        bytes memory good = migraOf(born(bVector(1, 1, true)));
        Migra memory m = parseMigra(good);
        Cert memory c = m.certs[0];
        bytes memory badRoot = withOpening(good, m.tailAt, m.tail.pqEpoch + 1, m.tail.keyIds);
        uint8 j = uint8(good[c.proofsAt]);
        rejects(setByte(badRoot, c.proofsAt, (j + 1) % 4), 0, badEncoding(), "(3g,4): index, root");
        rejects(withFalseSignature(badRoot, c.proofsAt), 0, badAuth(), "(3g,4): false proof, root");
    }

    /// @dev (4 root, 5 grammar): the final opening decides before module, code hash, pair and end. SLH: 2 + 2
    /// (paired positive).
    function test_MIGRA_pair_4_5_BadConfig() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        bytes memory badRoot = withOpening(good, m.tailAt, m.tail.pqEpoch + 1, m.tail.keyIds);
        rejectsUnverified(truncate(badRoot, badRoot.length - 1), badConfig(), "(4,5): root, pair cut");
        rejectsUnverified(truncate(badRoot, m.moduleAt + 7), badConfig(), "(4,5): root, module cut");
        rejectsUnverified(bytes.concat(badRoot, hex"01"), badConfig(), "(4,5): root, one byte more");
        rejectsUnverified(setByte(badRoot, m.pairAt + LEG, 9), badConfig(), "(4,5): root, leg index 9");
        migrates(good, "paired positive");
    }

    /// @dev (5 end, 6): the grammar and the exact end decide before validModulePair. SLH: 2 + 2 (paired positive).
    function test_MIGRA_pair_5_6_BadEncoding() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        bytes memory badPair = withModule(good, m, address(0), keccak256("code"));
        rejectsUnverified(bytes.concat(badPair, hex"00"), badEncoding(), "(5,6): one byte more, (0, hash)");
        rejectsUnverified(truncate(badPair, badPair.length - 1), badEncoding(), "(5,6): pair cut, (0, hash)");
        rejectsUnverified(setByte(badPair, m.pairAt, 4), badEncoding(), "(5,6): leg index 4, (0, hash)");
        bytes memory emptyHash = withModule(good, m, address(0xC0FFEE), EMPTY_CODE_HASH);
        rejectsUnverified(bytes.concat(emptyHash, hex"00"), badEncoding(), "(5,6): one byte more, (module, empty)");
        migrates(good, "paired positive");
    }

    /// @dev (6, 7): validModulePair decides before the pair, with no call to the verifier. SLH: 2 + 2 (paired
    /// positive).
    function test_MIGRA_pair_6_7_BadConfig() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        bytes memory badPair = withModule(good, m, address(0xC0FFEE), bytes32(0));
        rejectsUnverified(swapLegs(badPair, m.pairAt), badConfig(), "(6,7): (module, 0), legs exchanged");
        rejectsUnverified(withFalseSignature(badPair, m.pairAt), badConfig(), "(6,7): (module, 0), false signature");
        rejectsUnverified(repeatLeg(badPair, m.pairAt, true), badConfig(), "(6,7): (module, 0), leg repeated");
        migrates(good, "paired positive");
    }

    /// @dev Spec §6.2: (1)-(4) false with a failing verifier give BadAuth and no call to the verifier,
    /// on the certificate pair and on the final pair. The paired positive runs first, on the same state: a counted
    /// expectation of zero calls forbids every later call (its own positive control is
    /// test_MIGRA_pair_verifierWithoutCode_callCounted_certificatePair). SLH: 2 + 4 (paired positive).
    function test_MIGRA_pair_structural_verifierDown_BadAuth() public {
        bytes memory good = migraOf(born(A_K1));
        Migra memory m = parseMigra(good);
        uint256 snap = vm.snapshotState();
        migrates(good, "paired positive");
        vm.revertToState(snap);
        installRevertingVerifier();
        rejectsUnverified(swapLegs(good, m.certs[0].pairAt), badAuth(), "certificate pair: a > b, verifier down");
        rejectsUnverified(
            setByte(good, m.certs[0].pairAt + LEG, 3), badAuth(), "certificate pair: zero fingerprint, verifier down"
        );
        removeVerifier();
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(0));
        rejects(repeatLeg(good, m.certs[0].pairAt, false), 0, badAuth(), "certificate pair: a = b, no verifier code");
    }

    /// @dev The same with the final pair (MIGRA without certificates); its counted zero has its positive control in
    /// test_MIGRA_pair_verifierWithoutCode_callCounted_finalPair. SLH: 2 + 2 (paired positive).
    function test_MIGRA_pair_structural_verifierDown_finalPair_BadAuth() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        uint256 snap = vm.snapshotState();
        migrates(good, "paired positive");
        vm.revertToState(snap);
        installRevertingVerifier();
        rejectsUnverified(swapLegs(good, m.pairAt), badAuth(), "final pair: a > b, verifier down");
        rejectsUnverified(repeatLeg(good, m.pairAt, true), badAuth(), "final pair: a = b, verifier down");
        removeVerifier();
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(0));
        rejects(withLegKey(good, m.pairAt + LEG, wordIn(good, m.pairAt + 1)), 0, badAuth(), "final pair: key, no code");
    }

    /// @dev Positive control of the counted expectation of zero calls to the verifier without code, same cheatcode,
    /// same account, state and path: with (1)-(4) true the checks contract calls the address of the verifier once,
    /// finds no code, and the delivery is BadState (spec §6.2 driver: arrest at the first error). Certificate pair.
    /// SLH: 2.
    function test_MIGRA_pair_verifierWithoutCode_callCounted_certificatePair() public {
        bytes memory good = migraOf(born(A_K1));
        removeVerifier();
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(1));
        rejects(good, 0, badState(), "certificate pair: verifier without code");
    }

    /// @dev The same with the final pair (MIGRA without certificates). SLH: 2.
    function test_MIGRA_pair_verifierWithoutCode_callCounted_finalPair() public {
        bytes memory good = migraOf(born(A_K0));
        removeVerifier();
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(1));
        rejects(good, 0, badState(), "final pair: verifier without code");
    }
}
