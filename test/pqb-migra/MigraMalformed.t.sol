// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 30 real SLH verifications per test (births included); none in setUp.
// Closed malformed classes of the test plan §1.4 applied to the grammar of SEL_MIGRA (spec §5.6, §7.7, §7.8):
// truncation at every field boundary, bytes after the end, k out of domain, indices and lengths out of range,
// hostile order of certificates and proofs, repeated and missing entries, bit flips of the openings and fields.
// Generated cases draw from the registered seed below. Grammar negatives whose defect lies after an SLH step use
// the order-only verifier (answers 1) at every boundary, and the real verifier at the edges of each field.

import {console} from "forge-std/Test.sol";
import {MigraBench} from "./MigraBench.sol";
import {Cert, PqbWire} from "../pq/PqbKit.sol";

contract MigraMalformedTest is MigraBench {
    /// @dev Registered seed of every generated case of this file.
    bytes32 internal constant MALFORMED_SEED = keccak256("glaux.migra.malformed.v1");

    function _draw(uint256 i) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(MALFORMED_SEED, i)));
    }

    // -------------------------------------------------------------------------------------- truncations

    /// @dev Field boundaries of a MIGRA with one certificate and one new fingerprint (spec §5.6): selector, k, each
    /// field of the certificate opening, each new fingerprint, each part of each leg (index, key, signature), the
    /// proof, the final opening, module, code hash, the final pair.
    function _boundaries(bytes memory wire) private pure returns (uint256[] memory b) {
        Migra memory m = parseMigra(wire);
        Cert memory c = m.certs[0];
        b = new uint256[](30);
        uint256 n;
        b[n++] = 4;
        b[n++] = 5;
        b[n++] = c.at + 4;
        for (uint256 i = 0; i < 4; i++) {
            b[n++] = c.at + PQ_OPENING + 32 * i;
        }
        uint256[3] memory legs = [c.pairAt, c.pairAt + LEG, c.proofsAt];
        for (uint256 i = 0; i < 3; i++) {
            b[n++] = legs[i];
            b[n++] = legs[i] + 1;
            b[n++] = legs[i] + 33;
        }
        b[n++] = m.tailAt;
        b[n++] = m.tailAt + 4;
        b[n++] = m.tailAt + 36;
        b[n++] = m.moduleAt;
        b[n++] = m.moduleAt + 20;
        b[n++] = m.pairAt;
        b[n++] = m.pairAt + 1;
        b[n++] = m.pairAt + 33;
        b[n++] = m.pairAt + LEG;
        b[n++] = m.pairAt + LEG + 1;
        b[n++] = m.pairAt + LEG + 33;
        b[n++] = wire.length;
        assembly ("memory-safe") {
            mstore(b, n)
        }
    }

    /// @dev Every prefix of length b - 1, b and b + 1 around each boundary (below the full length) is BadEncoding:
    /// the preceding fields of a valid wire pass, and the first missing byte is a grammar defect. Order-only
    /// verifier. SLH: 4 (birth, before the verifier is replaced).
    function test_MIGRA_8m_BadEncoding_truncationAtEveryFieldBoundary() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        installYesVerifier();
        uint256[] memory b = _boundaries(wire);
        for (uint256 i = 0; i < b.length; i++) {
            uint256 from = b[i] > 4 ? b[i] - 1 : 4;
            uint256 to = b[i] + 2 < wire.length ? b[i] + 2 : wire.length;
            rejectsEveryPrefix(wire, from, to, badEncoding(), string.concat("boundary ", vm.toString(b[i])));
        }
    }

    /// @dev The same with the real verifier at the edges of the fields after an SLH step: the proof missing, the
    /// proof one byte short, the final opening one byte short, the code hash one byte short, the final pair one
    /// byte short. SLH: 4 + 2 + 2 + 3 + 3 + 3 = 17.
    function test_MIGRA_8m_BadEncoding_truncationAfterSlhSteps_realVerifier() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        Migra memory m = parseMigra(wire);
        Cert memory c = m.certs[0];
        uint256[5] memory cuts =
            [c.proofsAt, c.proofsAt + LEG - 1, m.tailAt + PQ_OPENING - 1, m.pairAt - 1, wire.length - 1];
        for (uint256 i = 0; i < 5; i++) {
            rejects(truncate(wire, cuts[i]), 0, badEncoding(), string.concat("cut at ", vm.toString(cuts[i])));
        }
    }

    // ------------------------------------------------------------------------------- bytes after the end

    /// @dev One zero byte, one 0xff byte, one word, a whole PqSig after the final pair. SLH: 2 + 2 + 2 (paired
    /// positive).
    function test_MIGRA_8m_BadEncoding_bytesAfterTheEnd() public {
        bytes memory k0 = migraOf(born(A_K0));
        Migra memory m = parseMigra(k0);
        bytes[4] memory tails =
            [bytes(hex"00"), bytes(hex"ff"), abi.encodePacked(bytes32(0)), slice(k0, m.pairAt, m.pairAt + LEG)];
        for (uint256 i = 0; i < 4; i++) {
            rejectsUnverified(bytes.concat(k0, tails[i]), badEncoding(), string.concat("tail ", vm.toString(i)));
        }
        (, bytes[] memory one) = readVector(A_K1);
        rejects(bytes.concat(migraOf(one), hex"00"), 0, badEncoding(), "one certificate, one byte more");
        migrates(k0, "paired positive");
    }

    // ---------------------------------------------------------------------------------------- k

    /// @dev k drawn in [5, 255] from the seed, and the two ends 5 and 255. SLH: 2 + 2 (paired positive).
    function test_MIGRA_8m_BadEncoding_kOutOfDomain_seeded() public {
        console.logBytes32(MALFORMED_SEED);
        bytes memory wire = migraOf(born(A_K0));
        rejectsUnverified(setByte(wire, 4, 5), badEncoding(), "k 5");
        rejectsUnverified(setByte(wire, 4, 255), badEncoding(), "k 255");
        for (uint256 i = 0; i < 16; i++) {
            uint8 k = uint8(5 + _draw(i) % 251);
            rejectsUnverified(setByte(wire, 4, k), badEncoding(), string.concat("k drawn ", vm.toString(k)));
        }
        migrates(wire, "paired positive");
    }

    // -------------------------------------------------------------------------- k against the wire

    /// @dev The four words read as newKeyIds at `at` pass the rule of spec §7.7: at least two non-zero, no repeated
    /// non-zero one.
    function _newIdsPass(bytes memory wire, uint256 at) private pure returns (bool) {
        bytes32[4] memory ids;
        uint256 nonZero;
        for (uint256 i = 0; i < 4; i++) {
            ids[i] = wordIn(wire, at + 32 * i);
            if (ids[i] != 0) nonZero++;
        }
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = i + 1; j < 4; j++) {
                if (ids[i] != 0 && ids[i] == ids[j]) return false;
            }
        }
        return nonZero >= 2;
    }

    /// @dev The k byte names fewer or more certificates than the wire carries (spec §5.6: no count but k; §7.7: each
    /// certificate is verified before the next one is read; §7.8: grammar and exact end before the final pair).
    /// Fewer: the opening of the next certificate is read as the final opening; it opens the in-scene root, and the
    /// rest of the wire breaks the exact end. More: the final opening is read as the opening of one more
    /// certificate; it opens the in-scene root, the 128 bytes after it pass as new fingerprints, and the pair of that
    /// certificate runs past the end. BadEncoding in every case, after the verifications of the certificates read
    /// before the defect and no other. The setup checks the two conditions on the bytes. Account A. SLH: 2 + 0 + 0 +
    /// 2 + 2 + 6 (paired positive).
    function test_MIGRA_8m_BadEncoding_kAgainstTheCertificatesOfTheWire() public {
        (, bytes[] memory zero) = readVector(A_K0);
        (, bytes[] memory one) = readVector(A_K1);
        bytes memory k2 = migraOf(born(A_K2));
        bytes memory k0 = migraOf(zero);
        bytes memory k1 = migraOf(one);
        bytes32 root = pqRootNow();
        Migra memory m0 = parseMigra(k0);
        Migra memory m1 = parseMigra(k1);
        Migra memory m2 = parseMigra(k2);
        // k = 0 on the wire with one certificate: the certificate opening is the final opening.
        assertEq(openingVerdict(k1, 5, root), bytes(""), "setup: the certificate opening opens the in-scene root");
        rejectsUnverified(setByte(k1, 4, 0), badEncoding(), "k = 0, one certificate in the wire");
        // k = 1 on the wire without certificates: the final opening is a certificate opening.
        assertTrue(_newIdsPass(k0, m0.tailAt + PQ_OPENING), "setup: the bytes after the opening pass as newKeyIds");
        rejectsUnverified(setByte(k0, 4, 1), badEncoding(), "k = 1, no certificate in the wire");
        // k = 1 on the wire with two certificates: the second certificate opening is the final opening.
        assertEq(m2.certs[1].oldRoot, m2.certs[0].newRoot, "setup: the second certificate opens the first new root");
        expectCertificates(k2, 1);
        expectNextCount(2);
        rejects(setByte(k2, 4, 1), 0, badEncoding(), "k = 1, two certificates in the wire");
        // k = 2 on the wire with one certificate: the final opening is the opening of a second certificate.
        assertEq(m1.tail.pqRoot, m1.certs[0].newRoot, "setup: the final opening opens the new root");
        assertTrue(_newIdsPass(k1, m1.tailAt + PQ_OPENING), "setup: the bytes after the opening pass as newKeyIds");
        expectCertificates(k1, 1);
        expectNextCount(2);
        rejects(setByte(k1, 4, 2), 0, badEncoding(), "k = 2, one certificate in the wire");
        migrates(k2, "paired positive");
    }

    // -------------------------------------------------------------------------- indices and lengths

    /// @dev Leg indices drawn in [4, 255] on the certificate pair and on the final pair. No verifier call. SLH: 2 + 4
    /// (paired positive).
    function test_MIGRA_8m_BadEncoding_legIndexOutOfRange_seeded() public {
        bytes memory k1 = migraOf(born(A_K1));
        (, bytes[] memory zero) = readVector(A_K0);
        bytes memory k0 = migraOf(zero);
        Migra memory m1 = parseMigra(k1);
        Migra memory m0 = parseMigra(k0);
        uint256[4] memory legs = [m1.certs[0].pairAt, m1.certs[0].pairAt + LEG, m0.pairAt, m0.pairAt + LEG];
        for (uint256 i = 0; i < 4; i++) {
            bytes memory target = i < 2 ? k1 : k0;
            for (uint256 t = 0; t < 4; t++) {
                uint8 index = uint8(4 + _draw(100 + 4 * i + t) % 252);
                rejectsUnverified(
                    setByte(target, legs[i], index),
                    badEncoding(),
                    string.concat("leg ", vm.toString(i), " index ", vm.toString(index))
                );
            }
        }
        migrates(k1, "paired positive");
    }

    /// @dev Proof index drawn in [4, 255]. SLH: 4 + 3 x 2.
    function test_MIGRA_8m_BadEncoding_proofIndexOutOfRange_seeded() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        uint256 at = parseMigra(wire).certs[0].proofsAt;
        for (uint256 t = 0; t < 3; t++) {
            uint8 index = uint8(4 + _draw(200 + t) % 252);
            rejects(setByte(wire, at, index), 0, badEncoding(), string.concat("proof index ", vm.toString(index)));
        }
    }

    /// @dev A signature of 7855 or 7857 bytes in a leg of the final pair (one byte removed or added inside the
    /// signature): the fixed lengths of PqSig move every following field, and the wire fails its grammar before
    /// any verification. SLH: 2 + 2 (paired positive).
    function test_MIGRA_8m_BadEncoding_signatureLength() public {
        bytes memory wire = migraOf(born(A_K0));
        Migra memory m = parseMigra(wire);
        uint256[2] memory legs = [m.pairAt, m.pairAt + LEG];
        for (uint256 i = 0; i < 2; i++) {
            uint256 inside = legs[i] + 33 + 4000;
            bytes memory shorter = bytes.concat(slice(wire, 0, inside), slice(wire, inside + 1, wire.length));
            bytes memory longer = concat3(slice(wire, 0, inside), hex"5a", slice(wire, inside, wire.length));
            rejectsUnverified(shorter, badEncoding(), string.concat("leg ", vm.toString(i), ": 7855 bytes"));
            rejectsUnverified(longer, badEncoding(), string.concat("leg ", vm.toString(i), ": 7857 bytes"));
        }
        migrates(wire, "paired positive");
    }

    // -------------------------------------------------------------------------------- hostile order

    /// @dev Two certificates exchanged, three in reverse order: the first certificate read does not open the
    /// in-scene root (spec §6.3: a chain applies in order). SLH: 2 + 6 (paired positive).
    function test_MIGRA_8m_BadConfig_certificatesOutOfOrder() public {
        (, bytes[] memory three) = readVector(A_K3);
        bytes memory k2 = migraOf(born(A_K2));
        Migra memory m = parseMigra(k2);
        Cert memory c0 = m.certs[0];
        Cert memory c1 = m.certs[1];
        bytes memory exchanged = bytes.concat(
            slice(k2, 0, 5), slice(k2, c1.at, c1.end), slice(k2, c0.at, c0.end), slice(k2, c1.end, k2.length)
        );
        rejectsUnverified(exchanged, badConfig(), "two certificates exchanged");
        bytes memory k3 = migraOf(three);
        Migra memory t = parseMigra(k3);
        bytes memory reversed = bytes.concat(
            slice(k3, 0, 5),
            slice(k3, t.certs[2].at, t.certs[2].end),
            slice(k3, t.certs[1].at, t.certs[1].end),
            slice(k3, t.certs[0].at, t.certs[0].end)
        );
        reversed = bytes.concat(reversed, slice(k3, t.certs[2].end, k3.length));
        rejectsUnverified(reversed, badConfig(), "three certificates in reverse order");
        migrates(k2, "paired positive");
    }

    /// @dev The two proofs of a certificate with two new fingerprints exchanged: the first proof read carries the
    /// index of the second position (BadEncoding, spec §7.7), after the pair of the certificate. SLH: 4 + 2.
    function test_MIGRA_8m_BadEncoding_proofsOutOfOrder() public {
        bytes memory wire = migraOf(born(bVector(1, 2, false)));
        Cert memory c = parseMigra(wire).certs[0];
        assertEq(c.proofs, 2, "setup: two new fingerprints");
        bytes memory exchanged = bytes.concat(
            slice(wire, 0, c.proofsAt),
            slice(wire, c.proofsAt + LEG, c.proofsAt + 2 * LEG),
            slice(wire, c.proofsAt, c.proofsAt + LEG),
            slice(wire, c.end, wire.length)
        );
        rejects(exchanged, 0, badEncoding(), "proofs exchanged");
    }

    // ------------------------------------------------------------------- repeated and missing entries

    /// @dev The outcome that spec §7.7 gives when a PqSig of the proofs of position `j` (new fingerprint `id`) is
    /// read at `at`: BadEncoding when missing, with an index out of [0,3] or other than j; BadAuth when its key
    /// does not hash to the fingerprint; empty when the binding holds.
    function _proofVerdict(bytes memory wire, uint256 at, uint256 j, bytes32 id) private pure returns (bytes memory) {
        if (!PqbWire.pqSig(wire, at) || uint8(wire[at]) != j) return badEncoding();
        if (keccak256(abi.encodePacked(wordIn(wire, at + 1))) != id) return badAuth();
        return "";
    }

    /// @dev The same certificate twice (k = 2): the second does not open the root that the first put in scene.
    /// SLH: 2 + 2.
    function test_MIGRA_8m_BadConfig_sameCertificateTwice() public {
        bytes memory k1 = migraOf(born(A_K1));
        Cert memory c = parseMigra(k1).certs[0];
        bytes memory twice =
            bytes.concat(setByte(slice(k1, 0, 5), 4, 2), slice(k1, c.at, c.end), slice(k1, c.at, k1.length));
        rejects(twice, 0, badConfig(), "the same certificate twice");
    }

    /// @dev A proof repeated or missing: the bytes that follow are read as the next field (spec §5.6: no count is
    /// transmitted), and the outcome is the one those bytes give there. SLH: at most 4 + 3 + 2 = 9.
    function test_MIGRA_8m_repeatedOrMissingProof_outcomeOfTheBytes() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        Migra memory m = parseMigra(wire);
        Cert memory c = m.certs[0];
        bytes memory proof = slice(wire, c.proofsAt, c.end);
        // Repeated: after the proof, a second copy stands where the final opening starts.
        bytes memory repeated = concat3(slice(wire, 0, c.end), proof, slice(wire, c.end, wire.length));
        bytes memory expected = openingVerdict(repeated, c.end, c.newRoot);
        assertTrue(expected.length == 4, "a PqSig never opens the in-scene root");
        rejects(repeated, 0, expected, "proof repeated");
        // Missing: the final opening is read as the proof of position j.
        uint256 j = uint8(wire[c.proofsAt]);
        bytes memory missing = bytes.concat(slice(wire, 0, c.proofsAt), slice(wire, c.end, wire.length));
        bytes memory verdict = _proofVerdict(missing, c.proofsAt, j, c.newIds[j]);
        assertTrue(verdict.length == 4, "the final opening never passes as the proof");
        rejects(missing, 0, verdict, "proof missing");
    }

    /// @dev Extra proof on account A: a PqSig after the pair of a certificate without new fingerprint is read as the
    /// final opening. SLH: 2 + 2.
    function test_MIGRA_8m_extraProof_outcomeOfTheBytes() public {
        bytes memory k1 = migraOf(born(A_K1));
        Cert memory c = parseMigra(k1).certs[0];
        bytes memory extra =
            concat3(slice(k1, 0, c.end), slice(k1, c.pairAt, c.pairAt + LEG), slice(k1, c.end, k1.length));
        bytes memory expected = openingVerdict(extra, c.end, c.newRoot);
        assertTrue(expected.length == 4, "a PqSig never opens the in-scene root");
        rejects(extra, 0, expected, "extra proof");
    }

    // ------------------------------------------------------------------------------------- bit flips

    /// @dev One bit (drawn from the seed) of every byte of the final opening: the outcome of the opening read
    /// (BadEncoding when no longer canonical, BadConfig otherwise). No verifier call. SLH: 2 + 2 (paired positive).
    function test_MIGRA_8m_bitFlips_finalOpening_seeded() public {
        bytes memory wire = migraOf(born(A_K0));
        Migra memory m = parseMigra(wire);
        bytes32 root = pqRootNow();
        for (uint256 i = 0; i < PQ_OPENING; i++) {
            bytes memory flipped = flip(wire, m.tailAt + i, uint8(1 << (_draw(300 + i) % 8)));
            bytes memory expected = openingVerdict(flipped, m.tailAt, root);
            rejectsUnverified(flipped, expected, string.concat("final opening byte ", vm.toString(i)));
        }
        migrates(wire, "paired positive");
    }

    /// @dev One bit of every byte of the certificate opening. No verifier call. SLH: 2 + 4 (paired positive).
    function test_MIGRA_8m_bitFlips_certificateOpening_seeded() public {
        bytes memory wire = migraOf(born(A_K1));
        Cert memory c = parseMigra(wire).certs[0];
        bytes32 root = pqRootNow();
        for (uint256 i = 0; i < PQ_OPENING; i++) {
            bytes memory flipped = flip(wire, c.at + i, uint8(1 << (_draw(500 + i) % 8)));
            rejectsUnverified(
                flipped, openingVerdict(flipped, c.at, root), string.concat("certificate opening byte ", vm.toString(i))
            );
        }
        migrates(wire, "paired positive");
    }

    /// @dev Module 0 and code hash 0: one bit of a module byte gives (module, 0), one bit of a code-hash byte gives
    /// (0, hash): BadConfig, no verifier call. SLH: 2 + 2 (paired positive).
    function test_MIGRA_8m_bitFlips_moduleFields_moduleZero() public {
        bytes memory wire = migraOf(born(A_K0));
        Migra memory m = parseMigra(wire);
        for (uint256 i = 0; i < 52; i++) {
            bytes memory flipped = flip(wire, m.moduleAt + i, uint8(1 << (_draw(700 + i) % 8)));
            rejectsUnverified(flipped, badConfig(), string.concat("module field byte ", vm.toString(i)));
        }
        migrates(wire, "paired positive");
    }

    /// @dev Non-zero module: one bit of a module or code-hash byte (eight bytes drawn) keeps a valid pair but changes
    /// the MIGRA digest: BadAuth. SLH: 4 + 8 x 2.
    function test_MIGRA_8m_bitFlips_moduleFields_moduleSet_seeded() public {
        bytes memory wire = migraOf(born(bVector(0, 0, true)));
        Migra memory m = parseMigra(wire);
        for (uint256 t = 0; t < 8; t++) {
            uint256 i = _draw(900 + t) % 52;
            bytes memory flipped = flip(wire, m.moduleAt + i, uint8(1 << (_draw(950 + t) % 8)));
            Migra memory f = parseMigra(flipped);
            assertTrue(f.module != address(0) && f.codeHash != 0 && f.codeHash != EMPTY_CODE_HASH, "still a valid pair");
            rejects(flipped, 0, badAuth(), string.concat("module field byte ", vm.toString(i)));
        }
    }

    /// @dev One bit of a new fingerprint of the certificate (six bytes drawn): the vector stays valid, the new root
    /// changes, the certificate pair no longer signs the message: BadAuth. SLH: 2 + 6 x 2.
    function test_MIGRA_8m_bitFlips_newFingerprints_seeded() public {
        bytes memory wire = migraOf(born(A_K1));
        Cert memory c = parseMigra(wire).certs[0];
        for (uint256 t = 0; t < 6; t++) {
            uint256 i = _draw(1100 + t) % 64;
            bytes memory flipped = flip(wire, c.at + PQ_OPENING + i, uint8(1 << (_draw(1150 + t) % 8)));
            rejects(flipped, 0, badAuth(), string.concat("new fingerprint byte ", vm.toString(i)));
        }
    }
}
