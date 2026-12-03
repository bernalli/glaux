// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 30 real SLH verifications per test (births included); none in setUp.
// Order of the checks of SEL_MIGRA (spec §7.8 migra, §7.7 pqCert with PqOpening, §6.2 PqPair, §6.5
// validModulePair, §5.6 grammar): one negative for each step 1-8, the step number in the name. A negative whose
// expected error is BadState ends with its paired positive on the same state.

import {MigraBench} from "./MigraBench.sol";
import {PqbWorld, PqbWire, Cert, HashOpen, PqbWordVerifier, PqbSizedVerifier} from "../pq/PqbKit.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";

contract MigraOogVerifier {
    fallback() external payable {
        assembly {
            invalid()
        }
    }
}

contract MigraOrderTest is MigraBench {
    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev The paired positive: the unchanged wire succeeds on the state of `snapshot` (spec §7.8).
    function _control(uint256 snapshot, bytes memory good) private {
        vm.revertToState(snapshot);
        migrates(good, "paired positive");
    }

    function _ids(bytes32 a, bytes32 b, bytes32 c, bytes32 d) private pure returns (bytes32[4] memory ids) {
        ids[0] = a;
        ids[1] = b;
        ids[2] = c;
        ids[3] = d;
    }

    // ------------------------------------------------------------------------- step 1: state guard (BadState)

    /// @dev SLH: 4 (birth 2, paired positive 2).
    function test_MIGRA_1_BadState_unanchoredClone() public {
        (PqbWorld memory w, bytes[] memory data) = readVector(A_K0);
        boot(w, data[0]);
        bytes memory good = migraOf(data);
        assertEq(stateWord(), 0, "the clone is not initialized");
        rejectsUnverified(good, badState(), "step 1: ANCHORED off");
        assertTrue(deliver(data[0], 0).ok, "setup: birth");
        uint256 snap = vm.snapshotState();
        _control(snap, good);
    }

    /// @dev Synthetic states (vm.store of the state word): LOCK on, MODE_PQ on, both. SLH: 4.
    function test_MIGRA_1_BadState_synthetic_lockOrModePqOn() public {
        bytes memory good = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        uint256 st = stateWord();
        uint256[3] memory bits = [LOCK, MODE_PQ, LOCK | MODE_PQ];
        for (uint256 i = 0; i < 3; i++) {
            vm.revertToState(snap);
            syntheticState(st | bits[i]);
            rejectsUnverified(good, badState(), string.concat("step 1: synthetic bits ", vm.toString(bits[i])));
        }
        _control(snap, good);
    }

    /// @dev UPGRADED on (synthetic, with ANCHORED on): the core selects the upgraded copy A before the guards of the
    /// base body and does not filter LOCK or MODE_PQ there; A not admissible (zero, without code, or with a code hash
    /// other than the expected one) gives the four bytes of NoModule(), with no effect and no call to the verifier
    /// (spec §8.1 point 3: «con UPGRADED scritto dal test e A inammissibile lo stesso ingresso dà NoModule()»).
    /// Then the paired positive. SLH: 2 + 2.
    function test_MIGRA_1_NoModule_synthetic_upgradedOn() public {
        bytes memory good = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        uint256 st = stateWord();
        assertGt(ENTRY_ADDR.code.length, 0, "setup: the entry contract has code");
        address[3] memory copies = [address(0), address(0xC0FFEE), ENTRY_ADDR];
        bytes32[3] memory hashes = [bytes32(0), keccak256("upgraded copy"), keccak256("not the code of the entry")];
        uint256[3] memory others = [uint256(0), LOCK, MODE_PQ];
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j < 3; j++) {
                vm.revertToState(snap);
                syntheticState(st | UPGRADED | others[j]);
                syntheticModule(copies[i], 1, hashes[i]);
                rejectsUnverified(
                    good,
                    errorOf("NoModule"),
                    string.concat("UPGRADED on, copy ", vm.toString(i), ", other bits ", vm.toString(others[j]))
                );
            }
        }
        _control(snap, good);
    }

    // --------------------------------------------------------------------- step 2: k in [0,4] (BadEncoding)

    /// @dev SLH: 2 (birth) + 2 (paired positive).
    function test_MIGRA_2_BadEncoding_kOutOfDomain() public {
        bytes memory good = migraOf(born(A_K0));
        uint8[6] memory ks = [5, 6, 7, 128, 254, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            rejectsUnverified(setByte(good, 4, ks[i]), badEncoding(), string.concat("step 2: k ", vm.toString(ks[i])));
        }
        rejectsUnverified(abi.encodePacked(SEL_MIGRA), badEncoding(), "step 2: k missing");
        migrates(good, "paired positive");
    }

    // ------------------------------------------------------------- step 3: certificates at the head (§7.7)

    /// @dev 3a: the certificate opening is a PqOpening, canonical (spec §5.6). SLH: 2 + 4 (paired positive).
    function test_MIGRA_3a_BadEncoding_nonCanonicalCertOpening() public {
        bytes memory good = migraOf(born(A_K1));
        Migra memory m = parseMigra(good);
        Cert memory c = m.certs[0];
        rejectsUnverified(withOpening(good, c.at, 0, c.oldIds), badEncoding(), "step 3a: epoch 0 with fingerprints");
        rejectsUnverified(
            withOpening(good, c.at, c.epoch, _ids(0, 0, 0, 0)), badEncoding(), "step 3a: epoch 1 without fingerprint"
        );
        migrates(good, "paired positive");
    }

    /// @dev 3a: a HashOpening in place of the PqOpening of a certificate inside MIGRA. The bytes are read as a
    /// PqOpening (spec §5.6, §6.3): the outcome is the one those bytes give at that step. SLH: 2 + 4 (paired
    /// positive).
    function test_MIGRA_3a_hashOpeningInMigra_outcomeOfTheBytes() public {
        bytes[] memory data = born(A_K1);
        bytes memory good = migraOf(data);
        Migra memory m = parseMigra(good);
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(data[0], 4);
        require(ok, "birth opening");
        bytes memory hashed = slice(data[0], 4, h.end);
        bytes memory wire = concat3(slice(good, 0, 5), hashed, slice(good, 5 + PQ_OPENING, good.length));
        bytes memory expected = openingVerdict(wire, 5, m.certs[0].oldRoot);
        assertTrue(expected.length == 4, "a HashOpening never passes as the PqOpening of this account");
        rejectsUnverified(wire, expected, "step 3a: HashOpening inside MIGRA");
        // The same for the final opening of a MIGRA without certificates.
        bytes memory k0 = concat3(slice(good, 0, 4), hex"00", hashed);
        k0 = bytes.concat(k0, slice(good, m.moduleAt, good.length));
        rejectsUnverified(k0, openingVerdict(k0, 5, m.certs[0].oldRoot), "step 4: HashOpening as final opening");
        migrates(good, "paired positive");
    }

    /// @dev 3b: the certificate opening must open the in-scene root. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3b_BadConfig_certRootNotInScene() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        rejectsUnverified(withOpening(good, c.at, c.epoch + 1, c.oldIds), badConfig(), "step 3b: next epoch");
        bytes32[4] memory other = c.oldIds;
        other[0] = keccak256("another fingerprint");
        rejectsUnverified(withOpening(good, c.at, c.epoch, other), badConfig(), "step 3b: another fingerprint");
        other = c.oldIds;
        (other[0], other[1]) = (other[1], other[0]);
        rejectsUnverified(withOpening(good, c.at, c.epoch, other), badConfig(), "step 3b: fingerprints moved");
        migrates(good, "paired positive");
    }

    /// @dev 3b: the in-scene root must not be zero. Account without fingerprint (m = 0, birth without SLH): the
    /// canonical null opening opens the zero root. No MIGRA can succeed on that account, so the positive control of
    /// the zero verifier count runs on account A, same path, from the state before any world. SLH: 2 + 4 (account A).
    function test_MIGRA_3b_BadConfig_zeroRoot() public {
        (, bytes[] memory a) = readVector(A_K1);
        bytes memory wire = migraOf(a);
        uint256 empty = vm.snapshotState();
        born(C_ADOPT);
        assertEq(pqRootNow(), bytes32(0), "setup: the account has the zero root");
        bytes memory nullCert = withOpening(wire, 5, 0, _ids(0, 0, 0, 0));
        rejectsUnverified(nullCert, badConfig(), "step 3b: certificate on the zero root");
        vm.revertToState(empty);
        born(A_K1);
        migrates(wire, "positive control on account A");
    }

    /// @dev 3c: at least two non-zero new fingerprints and no repeated non-zero one. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3c_BadConfig_newKeyIds() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        uint256 at = c.at + PQ_OPENING;
        bytes32 x = c.newIds[0];
        bytes32 y = c.newIds[1];
        bytes32[4][7] memory bad = [
            _ids(x, 0, 0, 0),
            _ids(0, y, 0, 0),
            _ids(0, 0, 0, 0),
            _ids(x, x, 0, 0),
            _ids(x, y, x, 0),
            _ids(x, y, 0, x),
            _ids(0, 0, x, x)
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            rejectsUnverified(
                withNewIds(good, at, bad[i]), badConfig(), string.concat("step 3c: case ", vm.toString(i))
            );
        }
        migrates(good, "paired positive");
    }

    /// @dev 3c: the new fingerprints are cut. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3c_BadEncoding_newKeyIdsTruncated() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        uint256 at = c.at + PQ_OPENING;
        uint256[4] memory cuts = [at, at + 1, at + 64, at + 127];
        for (uint256 i = 0; i < 4; i++) {
            rejectsUnverified(
                truncate(good, cuts[i]), badEncoding(), string.concat("step 3c: cut at ", vm.toString(cuts[i]))
            );
        }
        migrates(good, "paired positive");
    }

    /// @dev 3d: the epoch of the certificate opening must be below 2^32 - 1. Synthetic: the stored root is written
    /// with the last epoch (vm.store), unreachable in a test history. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3d_Overflow_synthetic_lastEpoch() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        uint256 snap = vm.snapshotState();
        uint32 last = type(uint32).max;
        vm.store(acct, bytes32(PQ_ROOT_SLOT), GlauxRef.pqRoot(last, c.oldIds));
        rejectsUnverified(withOpening(good, c.at, last, c.oldIds), overflowError(), "step 3d: epoch 2^32 - 1");
        _control(snap, good);
    }

    /// @dev 3e grammar: the index of each leg is in [0,3]. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3e_BadEncoding_certLegIndex() public {
        bytes memory good = migraOf(born(A_K1));
        uint256 p = parseMigra(good).certs[0].pairAt;
        uint8[3] memory bad = [4, 5, 255];
        for (uint256 i = 0; i < 3; i++) {
            rejectsUnverified(setByte(good, p, bad[i]), badEncoding(), "step 3e: leg a index");
            rejectsUnverified(setByte(good, p + LEG, bad[i]), badEncoding(), "step 3e: leg b index");
        }
        migrates(good, "paired positive");
    }

    /// @dev The structural conditions (1)-(4) of PqPair, each false in turn on the pair at `p` of `good`
    /// (fingerprints `ids`): a > b, a = b (each leg repeated), an index on a zero fingerprint, a key that does not
    /// hash to the fingerprint of its index. BadAuth with no call to the verifier (spec §6.2), with the
    /// real verifier and with a verifier that reverts.
    function _structural(bytes memory good, uint256 p, bytes32[4] memory ids, string memory step) private {
        uint256 z0 = 4;
        uint256 z1 = 4;
        for (uint256 i = 0; i < 4; i++) {
            if (ids[i] == 0) {
                if (z0 == 4) z0 = i;
                else if (z1 == 4) z1 = i;
            }
        }
        bytes[] memory bad = new bytes[](5 + (z0 < 4 ? 1 : 0) + (z1 < 4 ? 1 : 0));
        bad[0] = swapLegs(good, p);
        bad[1] = repeatLeg(good, p, true);
        bad[2] = repeatLeg(good, p, false);
        bad[3] = withLegKey(good, p + LEG, wordIn(good, p + 1));
        bad[4] = withLegKey(good, p, wordIn(good, p + LEG + 1));
        uint256 n = 5;
        if (z0 < 4) bad[n++] = setByte(good, p + LEG, uint8(z0));
        if (z1 < 4) bad[n++] = setByte(setByte(good, p, uint8(z0)), p + LEG, uint8(z1));
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < bad.length; i++) {
            rejectsUnverified(bad[i], badAuth(), string.concat(step, ": structural case ", vm.toString(i)));
        }
        installRevertingVerifier();
        for (uint256 i = 0; i < bad.length; i++) {
            rejectsUnverified(
                bad[i], badAuth(), string.concat(step, ": structural case, verifier down ", vm.toString(i))
            );
        }
        vm.revertToState(snap);
    }

    /// @dev 3e: (1)-(4) false on the pair of the certificate. SLH: 2 + 4 (paired positive).
    function test_MIGRA_3e_BadAuth_certPairStructural_noVerifierCall() public {
        bytes memory good = migraOf(born(A_K1));
        Cert memory c = parseMigra(good).certs[0];
        _structural(good, c.pairAt, c.oldIds, "step 3e");
        migrates(good, "paired positive");
    }

    /// @dev 3e (5): one false signature (one bit of one leg), the other leg valid. SLH: 2 + 2 + 2.
    function test_MIGRA_3e_BadAuth_certFalseSignature() public {
        bytes memory good = migraOf(born(A_K1));
        uint256 p = parseMigra(good).certs[0].pairAt;
        rejects(withFalseSignature(good, p), 0, badAuth(), "step 3e: leg a signature false");
        rejects(withFalseSignature(good, p + LEG), 0, badAuth(), "step 3e: leg b signature false");
    }

    /// @dev Verifier faults with (1)-(4) true on the first verified pair (spec §6.2 SLH driver): a revert, no code,
    /// a word other than 0 and 1, an answer of another length give BadState; the word 0 gives BadAuth.
    function _verifierFaults(bytes memory good, string memory step) private {
        uint256 snap = vm.snapshotState();
        installRevertingVerifier();
        rejects(good, 0, badState(), string.concat(step, ": verifier reverts"));
        vm.revertToState(snap);
        uint256[3] memory words = [uint256(2), uint256(1) << 8, type(uint256).max];
        for (uint256 i = 0; i < 3; i++) {
            installVerifier(address(new PqbWordVerifier(words[i])));
            rejects(good, 0, badState(), string.concat(step, ": verifier word ", vm.toString(words[i])));
            vm.revertToState(snap);
        }
        installVerifier(address(new PqbWordVerifier(0)));
        rejects(good, 0, badAuth(), string.concat(step, ": verifier word 0"));
        vm.revertToState(snap);
        uint256[5] memory sizes = [uint256(0), 1, 31, 33, 64];
        for (uint256 i = 0; i < 5; i++) {
            installVerifier(address(new PqbSizedVerifier(sizes[i])));
            rejects(good, 0, badState(), string.concat(step, ": verifier answer of ", vm.toString(sizes[i]), " bytes"));
            vm.revertToState(snap);
        }
        removeVerifier();
        rejects(good, 0, badState(), string.concat(step, ": verifier without code"));
        vm.revertToState(snap);
    }

    /// @dev 3e: verifier faults on the certificate pair; then the paired positive. SLH: 2 + 4.
    function test_MIGRA_3e_certVerifierFault() public {
        bytes memory good = migraOf(born(A_K1));
        uint256 snap = vm.snapshotState();
        _verifierFaults(good, "step 3e");
        _control(snap, good);
    }

    /// @dev 3g: the proof of the new fingerprint (account B, one certificate with one new fingerprint): index
    /// other than its position (BadEncoding), index out of [0,3] (BadEncoding), key that does not hash to the new
    /// fingerprint (BadAuth), false signature (BadAuth). SLH: 4 (birth) + 6 x 2 + 3 = 19.
    function test_MIGRA_3g_certNewFingerprintProof() public {
        bytes memory good = migraOf(born(bVector(1, 1, true)));
        Cert memory c = parseMigra(good).certs[0];
        assertEq(c.proofs, 1, "setup: one new fingerprint");
        uint256 at = c.proofsAt;
        uint8 j = uint8(good[at]);
        for (uint8 v = 0; v < 4; v++) {
            if (v == j) continue;
            rejects(setByte(good, at, v), 0, badEncoding(), "step 3g: index of another position");
        }
        rejects(setByte(good, at, 4), 0, badEncoding(), "step 3g: index 4");
        rejects(setByte(good, at, 255), 0, badEncoding(), "step 3g: index 255");
        rejects(withLegKey(good, at, keccak256("not the new key")), 0, badAuth(), "step 3g: key binding");
        rejects(withFalseSignature(good, at), 0, badAuth(), "step 3g: false signature");
    }

    /// @dev 3g: the verifier fails only on the proof of the new fingerprint (its PQCERTKEY digest): BadState; it
    /// answers the word 0 there: BadAuth. SLH: 4 + 2 x 2 + 5 (paired positive).
    function test_MIGRA_3g_certProofVerifierFault() public {
        bytes memory good = migraOf(born(bVector(1, 1, true)));
        Cert memory c = parseMigra(good).certs[0];
        uint256 j = uint8(good[c.proofsAt]);
        bytes32 d = pqCertKeyDigest(c.oldRoot, c.newRoot, j, c.newIds[j]);
        uint256 snap = vm.snapshotState();
        installSelectiveVerifier(d, 0, 1, 0);
        rejects(good, 0, badState(), "step 3g: verifier reverts on the proof");
        vm.revertToState(snap);
        installSelectiveVerifier(d, 0, 2, 0);
        rejects(good, 0, badAuth(), "step 3g: verifier answers 0 on the proof");
        _control(snap, good);
    }

    // --------------------------------------------------------------------------- step 4: final opening

    /// @dev SLH: 2 + 2 (paired positive).
    function test_MIGRA_4_BadEncoding_nonCanonicalFinalOpening() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        rejectsUnverified(withOpening(good, m.tailAt, 0, m.tail.keyIds), badEncoding(), "step 4: epoch 0");
        rejectsUnverified(withOpening(good, m.tailAt, 1, _ids(0, 0, 0, 0)), badEncoding(), "step 4: no fingerprint");
        migrates(good, "paired positive");
    }

    /// @dev SLH: 2 + 2 (paired positive).
    function test_MIGRA_4_BadConfig_finalRootNotInScene() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        rejectsUnverified(withOpening(good, m.tailAt, m.tail.pqEpoch + 1, m.tail.keyIds), badConfig(), "step 4: epoch");
        bytes32[4] memory other = m.tail.keyIds;
        other[2] = keccak256("a third fingerprint");
        rejectsUnverified(withOpening(good, m.tailAt, m.tail.pqEpoch, other), badConfig(), "step 4: vector");
        migrates(good, "paired positive");
    }

    /// @dev With one certificate the final opening opens the root that the certificate puts in scene: the root of
    /// before the certificate is no longer current (spec §6.2, §7.8). SLH: 2 + 2 (certificate pair).
    function test_MIGRA_4_BadConfig_finalOpeningOnTheRootBeforeTheCertificate() public {
        bytes memory good = migraOf(born(A_K1));
        Migra memory m = parseMigra(good);
        Cert memory c = m.certs[0];
        rejects(withOpening(good, m.tailAt, c.epoch, c.oldIds), 0, badConfig(), "step 4: root before the certificate");
    }

    /// @dev Account without fingerprint (m = 0): the final opening is the canonical null opening of the zero root.
    /// The positive control of the zero verifier count runs on account A, same path (no MIGRA can succeed on the
    /// account without fingerprint). SLH: 0 + 4 (account A).
    function test_MIGRA_4_BadConfig_zeroRoot() public {
        (, bytes[] memory a) = readVector(A_K0);
        bytes memory wire = migraOf(a);
        uint256 empty = vm.snapshotState();
        born(C_ADOPT);
        assertEq(pqRootNow(), bytes32(0), "setup: the account has the zero root");
        rejectsUnverified(withOpening(wire, 5, 0, _ids(0, 0, 0, 0)), badConfig(), "step 4: zero root");
        vm.revertToState(empty);
        born(A_K0);
        migrates(wire, "positive control on account A");
    }

    // ---------------------------------------------------------------------- step 5: grammar and exact end

    /// @dev SLH: 2 + 2 (paired positive).
    function test_MIGRA_5_BadEncoding_finalFieldsAndEnd() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        uint256[9] memory cuts = [
            m.moduleAt,
            m.moduleAt + 19,
            m.moduleAt + 20,
            m.moduleAt + 51,
            m.pairAt,
            m.pairAt + 33,
            m.pairAt + LEG,
            m.pairAt + LEG + 33,
            good.length - 1
        ];
        for (uint256 i = 0; i < cuts.length; i++) {
            rejectsUnverified(
                truncate(good, cuts[i]), badEncoding(), string.concat("step 5: cut at ", vm.toString(cuts[i]))
            );
        }
        rejectsUnverified(setByte(good, m.pairAt, 4), badEncoding(), "step 5: leg a index 4");
        rejectsUnverified(setByte(good, m.pairAt + LEG, 4), badEncoding(), "step 5: leg b index 4");
        rejectsUnverified(bytes.concat(good, hex"00"), badEncoding(), "step 5: one byte more");
        rejectsUnverified(bytes.concat(good, new bytes(32)), badEncoding(), "step 5: one word more");
        migrates(good, "paired positive");
    }

    // ------------------------------------------------------------------------- step 6: validModulePair

    /// @dev Module 0 with a non-zero hash; a non-zero module with the zero hash or with keccak256(""). SLH: 2 + 2
    /// (paired positive).
    function test_MIGRA_6_BadConfig_invalidModulePair() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        address x = address(0xC0FFEE);
        rejectsUnverified(withModule(good, m, address(0), keccak256("code")), badConfig(), "step 6: (0, hash)");
        rejectsUnverified(withModule(good, m, x, bytes32(0)), badConfig(), "step 6: (module, 0)");
        rejectsUnverified(withModule(good, m, x, EMPTY_CODE_HASH), badConfig(), "step 6: (module, keccak256(\"\"))");
        migrates(good, "paired positive");
    }

    /// @dev The same three invalid pairs from a wire signed with a non-zero module. SLH: 4 + 2 (paired positive).
    function test_MIGRA_6_BadConfig_invalidModulePair_fromModuleWire() public {
        bytes memory good = migraOf(born(bVector(0, 0, true)));
        Migra memory m = parseMigra(good);
        assertTrue(m.module != address(0) && m.codeHash != 0, "setup: a non-zero module");
        rejectsUnverified(withModule(good, m, address(0), m.codeHash), badConfig(), "step 6: (0, hash)");
        rejectsUnverified(withModule(good, m, m.module, bytes32(0)), badConfig(), "step 6: (module, 0)");
        rejectsUnverified(withModule(good, m, m.module, EMPTY_CODE_HASH), badConfig(), "step 6: (module, empty)");
        migrates(good, "paired positive");
    }

    // ------------------------------------------------------------------- step 7: PqPair on the MIGRA digest

    /// @dev SLH: 2 + 2 (paired positive).
    function test_MIGRA_7_BadAuth_finalPairStructural_noVerifierCall() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        _structural(good, m.pairAt, m.tail.keyIds, "step 7");
        migrates(good, "paired positive");
    }

    /// @dev One false signature on the final pair. SLH: 2 + 2 + 2.
    function test_MIGRA_7_BadAuth_finalFalseSignature() public {
        bytes memory good = migraOf(born(A_K0));
        Migra memory m = parseMigra(good);
        rejects(withFalseSignature(good, m.pairAt), 0, badAuth(), "step 7: leg a signature false");
        rejects(withFalseSignature(good, m.pairAt + LEG), 0, badAuth(), "step 7: leg b signature false");
    }

    /// @dev A pair valid for another MIGRA message: another module, another code hash, or the root before the
    /// certificate (the final pair of the MIGRA without certificate on the same account). SLH: 4 + 3 x 2.
    function test_MIGRA_7_BadAuth_pairOfAnotherMessage() public {
        bytes memory good = migraOf(born(bVector(0, 0, true)));
        Migra memory m = parseMigra(good);
        rejects(withModule(good, m, address(0xC0FFEE), m.codeHash), 0, badAuth(), "step 7: another module");
        rejects(withModule(good, m, m.module, keccak256("other code")), 0, badAuth(), "step 7: another code hash");
        rejects(withModule(good, m, address(0), bytes32(0)), 0, badAuth(), "step 7: module removed");
    }

    /// @dev The final pair signed on the root before the certificate, on a MIGRA whose certificate moved the root.
    /// SLH: 2 + 4.
    function test_MIGRA_7_BadAuth_finalPairOnTheRootBeforeTheCertificate() public {
        (, bytes[] memory zero) = readVector(A_K0);
        bytes memory good = migraOf(born(A_K1));
        Migra memory m = parseMigra(good);
        bytes memory old = migraOf(zero);
        Migra memory o = parseMigra(old);
        bytes memory wire = splice(good, m.pairAt, slice(old, o.pairAt, old.length));
        rejects(wire, 0, badAuth(), "step 7: pair signed on the root before the certificate");
    }

    /// @dev Verifier faults on the final pair; then the paired positive. SLH: 2 + 2.
    function test_MIGRA_7_finalVerifierFault() public {
        bytes memory good = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        _verifierFaults(good, "step 7");
        _control(snap, good);
    }

    /// @dev Account with one fingerprint (m = 1, adoption of spec §6.2 R1-c): the opening is current and not zero,
    /// but no pair of two distinct non-zero fingerprints exists, so every grammatical pair fails (1)-(4): BadAuth,
    /// no call to the verifier (spec §6.2 «Autorità»). No MIGRA can succeed on that account, so the positive control
    /// of the zero verifier count runs on account A, same path, from the state before any world. SLH: 1 (adoption) +
    /// 1 (its proof read by the kit) + 4 (account A).
    function test_MIGRA_7_BadAuth_singleFingerprint_noVerifierCall() public {
        (, bytes[] memory a) = readVector(A_K0);
        bytes memory wire = migraOf(a);
        uint256 empty = vm.snapshotState();
        born(C_ADOPT);
        bytes memory adopt = stepData(C_ADOPT, 1);
        assertTrue(deliver(adopt, 0).ok, "setup: adoption of one fingerprint");
        bytes32 root = pqRootNow();
        assertTrue(root != 0, "setup: a non-zero root");
        // The final opening that opens the current root: epoch 1, the adopted fingerprint at position 0.
        bytes32[4] memory ids = _adoptedVector(adopt);
        assertEq(GlauxRef.pqRoot(1, ids), root, "setup: the adopted vector opens the current root");
        Migra memory m = parseMigra(wire);
        bytes memory single = withOpening(wire, m.tailAt, 1, ids);
        rejectsUnverified(single, badAuth(), "step 7: one fingerprint, legs 0 and 1");
        rejectsUnverified(setByte(single, m.pairAt + LEG, 2), badAuth(), "step 7: one fingerprint, legs 0 and 2");
        installRevertingVerifier();
        rejectsUnverified(single, badAuth(), "step 7: one fingerprint, verifier down");
        vm.revertToState(empty);
        born(A_K0);
        migrates(wire, "positive control on account A");
    }

    /// @dev The new vector W of the single op = 4 block of an adoption (spec §5.6 UpdateBlock:... PqOpeningOld(132)
    /// || newKeyIds(128) || ReserveProofs): one proof of 7889 bytes for one addition.
    function _adoptedVector(bytes memory adopt) private pure returns (bytes32[4] memory ids) {
        uint256 at = adopt.length - 7889 - 128;
        for (uint256 i = 0; i < 4; i++) {
            ids[i] = PqbWire.word(adopt, at + 32 * i);
        }
    }

    /// @dev Cross-family replay: a valid MIGRA pair spliced into a PQCERT pair and a valid PQCERT pair spliced
    /// into a MIGRA pair on the same initial root and keys both fail BadAuth (spec §5.7). SLH: 2 + 2 + 2.
    function test_MIGRA_7_BadAuth_crossFamilySignature() public {
        (, bytes[] memory zero) = readVector(A_K0);
        bytes memory k1 = migraOf(born(A_K1));
        bytes memory k0 = migraOf(zero);
        Migra memory m1 = parseMigra(k1);
        Migra memory m0 = parseMigra(k0);
        bytes memory migraInCert = splice(k1, m1.certs[0].pairAt, slice(k0, m0.pairAt, m0.pairAt + PAIR));
        rejects(migraInCert, 0, badAuth(), "step 3e: MIGRA pair replayed in PQCERT");
        bytes memory certInMigra = splice(k0, m0.pairAt, slice(k1, m1.certs[0].pairAt, m1.certs[0].pairAt + PAIR));
        rejects(certInMigra, 0, badAuth(), "step 7: PQCERT pair replayed in MIGRA");
    }

    /// @dev Verifier out-of-gas inside STATICCALL (simulated with INVALID consuming all forwarded gas): BadState,
    /// never BadAuth (spec §6.2). Then the paired positive. SLH: 2 + 2.
    function test_MIGRA_7_BadState_verifierOutOfGas() public {
        bytes memory good = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        installVerifier(address(new MigraOogVerifier()));
        rejects(good, 0, badState(), "step 7: verifier out-of-gas");
        _control(snap, good);
    }
}
