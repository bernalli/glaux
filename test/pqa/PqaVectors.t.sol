// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {VectorReader} from "../lib/VectorReader.sol";
import {BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase, PqProof, PqNegative} from "./PqaKit.sol";
import {PqaVectorPins} from "./PqaVectorPins.sol";

/// @notice Integrity of the birth possession vectors and the controls that do not need the account: the copied corpus
/// files match their checksums, the generated files match the pinned manifest, every vector is the public derivation
/// of its seeds, the real verifier accepts every positive signature and rejects every wrong-domain one.
/// @dev These tests hold before the account verifies possession proofs. They separate a defect of the vectors or of
/// the verifier from a defect of the account. Spec §11.3, lines 3421-3428 (real vectors, oracle independent of
/// the contract); §5.3 (commitment); §5.7, line 1381 (possession digest); §6.1, lines 1639-1646 (pure mode, empty
/// context, 32-byte message, hedged and deterministic signatures).
contract PqaVectorsTest is PqaKit {
    string[10] internal BIRTHS = [
        "n3-mask0001",
        "n3-mask1000",
        "n3-mask1010",
        "n3-mask0111",
        "n3-mask1111",
        "n4-mask0010",
        "n4-mask0100",
        "n4-mask0101",
        "n4-mask1011",
        "n4-mask1111"
    ];
    string[3] internal DUPLICATES = ["n3-dup-kk00", "n4-dup-kkl0", "n4-dup-k0lk"];

    function setUp() public override {
        super.setUp();
        installRealSlhVerifier();
    }

    // ------------------------------------------------------------------------------------------------ files

    /// @notice Every line of SHA256SUMS names a copied corpus file with that SHA-256, and the manifest lists the same
    /// files with the same hashes.
    function test_vectors_copiedFiles_matchChecksumsAndManifest() public view {
        string memory manifest = vm.readFile(string.concat(PQA_DIR, "PQA-MANIFEST.json"));
        assertEq(sha256(bytes(manifest)), PqaVectorPins.MANIFEST_SHA256, "manifest differs from its pin");
        string memory sums = vm.readFile(string.concat(PQA_DIR, "SHA256SUMS"));
        bytes memory raw = bytes(sums);
        uint256 lines;
        uint256 start;
        for (uint256 i = 0; i < raw.length; i++) {
            if (raw[i] != 0x0a) continue;
            _checkLine(manifest, VectorReader.slice(sums, start, i), lines);
            lines++;
            start = i + 1;
        }
        assertEq(start, raw.length, "SHA256SUMS must end with a newline");
        assertEq(lines, 11, "copied files");
        assertFalse(vm.keyExistsJson(manifest, ".copied[11]"), "manifest: extra copied file");
    }

    function _checkLine(string memory manifest, string memory line, uint256 i) private view {
        assertGt(bytes(line).length, 66, "SHA256SUMS line too short");
        bytes32 want = vm.parseBytes32(string.concat("0x", VectorReader.slice(line, 0, 64)));
        assertEq(VectorReader.slice(line, 64, 66), "  ", "SHA256SUMS separator");
        string memory name = VectorReader.slice(line, 66, bytes(line).length);
        assertEq(sha256(vm.readFileBinary(string.concat(PQA_DIR, name))), want, string.concat(name, ": SHA-256"));
        string memory at = string.concat(".copied[", vm.toString(i), "]");
        assertEq(vm.parseJsonString(manifest, string.concat(at, ".path")), name, "manifest: copied path");
        assertEq(vm.parseJsonBytes32(manifest, string.concat(at, ".sha256")), want, "manifest: copied hash");
    }

    /// @notice Every generated file has the SHA-256 that the pinned manifest records.
    function test_vectors_generatedFiles_matchPinnedManifest() public view {
        string memory manifest = vm.readFile(string.concat(PQA_DIR, "PQA-MANIFEST.json"));
        for (uint256 i = 0; i < PqaVectorPins.GENERATED_FILES; i++) {
            readPinned(vm.parseJsonString(manifest, string.concat(".generated[", vm.toString(i), "].path")));
        }
        assertFalse(
            vm.keyExistsJson(manifest, string.concat(".generated[", vm.toString(PqaVectorPins.GENERATED_FILES), "]")),
            "manifest: extra generated file"
        );
    }

    // --------------------------------------------------------------------------------------- public derivation

    /// @notice Each birth vector is the public derivation of its seeds (spec §5.3, lines 1175-1180; §5.8, lines
    /// 1426-1429): slot hashes from the typed keys, keyId = keccak256(pk), epoch 0/1, root, c, the CREATE2 address,
    /// and the possession digest of every fingerprint. The source file named by the vector is the copied one.
    function test_vectors_births_arePublicDerivations() public view {
        for (uint256 i = 0; i < BIRTHS.length; i++) {
            _checkDerivation(loadCase(BIRTHS[i]), true);
        }
        for (uint256 i = 0; i < DUPLICATES.length; i++) {
            _checkDerivation(loadCase(DUPLICATES[i]), false);
        }
    }

    function _checkDerivation(PqCase memory v, bool distinct) private pure {
        BBirth memory b = curveBirth(v);
        uint256 seen;
        uint256 mask;
        for (uint8 j = 0; j < 4; j++) {
            if (j < v.n) assertEq(b.h.slotHashes[j], v.slotHashes[j], string.concat(v.id, ": slot hash"));
            if (v.keyIds[j] == 0) continue;
            mask |= 1 << j;
            PqProof memory q = v.pq[seen++];
            assertEq(q.index, j, string.concat(v.id, ": proof position"));
            assertEq(q.keyId, v.keyIds[j], string.concat(v.id, ": proof fingerprint"));
            assertEq(keccak256(abi.encodePacked(q.pk)), v.keyIds[j], string.concat(v.id, ": keyId = keccak256(pk)"));
            assertEq(q.digest, pqDigest(b.c, j, v.keyIds[j]), string.concat(v.id, ": possession digest"));
            for (uint8 k = 0; k < j; k++) {
                if (distinct) assertTrue(v.keyIds[k] != v.keyIds[j], string.concat(v.id, ": fingerprints distinct"));
            }
        }
        assertEq(seen, v.pq.length, string.concat(v.id, ": one proof per fingerprint"));
        assertEq(mask, v.mask, string.concat(v.id, ": mask"));
        assertEq(v.pqEpoch, mask == 0 ? 0 : 1, string.concat(v.id, ": epoch"));
        assertEq(v.pqRoot, GlauxRef.pqRoot(v.pqEpoch, v.keyIds), string.concat(v.id, ": root"));
        assertEq(rootOf(b.h), v.pqRoot, string.concat(v.id, ": root of the opening"));
        assertEq(b.c, v.c, string.concat(v.id, ": c"));
        assertEq(b.acct, v.account, string.concat(v.id, ": account"));
    }

    // ------------------------------------------------------------------------------------- verifier controls

    /// @notice The real verifier, with the code hash of the lock, accepts every deterministic and every hedged
    /// signature of the birth vectors on its possession digest with the empty context, and rejects each with one
    /// bit flipped. The hedged signature differs from the deterministic one from its first 16 bytes on.
    function test_vectors_realVerifier_acceptsEveryPositiveSignature() public view {
        uint256 checked;
        for (uint256 i = 0; i < BIRTHS.length; i++) {
            PqCase memory v = loadCase(BIRTHS[i]);
            for (uint256 k = 0; k < v.pq.length; k++) {
                PqProof memory q = v.pq[k];
                assertTrue(slhAccepts(q.pk, "", q.digest, q.sigDet), string.concat(v.id, ": deterministic"));
                assertTrue(slhAccepts(q.pk, "", q.digest, q.sigHedged), string.concat(v.id, ": hedged"));
                assertTrue(bytes16(q.sigDet) != bytes16(q.sigHedged), string.concat(v.id, ": same randomizer"));
                assertFalse(slhAccepts(q.pk, "", q.digest, flipBit(q.sigDet, 100 + k, 0)), "flipped deterministic");
                assertFalse(slhAccepts(q.pk, "", q.digest, flipBit(q.sigHedged, 7855, 7)), "flipped hedged");
                assertFalse(slhAccepts(q.pk, "", ~q.digest, q.sigDet), "another message");
                checked++;
            }
        }
        assertEq(checked, 22, "proofs checked");
    }

    /// @notice The proofs of the duplicate vectors are real signatures too: the repeated fingerprint is their only
    /// defect.
    function test_vectors_realVerifier_acceptsDuplicateVectorSignatures() public view {
        for (uint256 i = 0; i < DUPLICATES.length; i++) {
            PqCase memory v = loadCase(DUPLICATES[i]);
            for (uint256 k = 0; k < v.pq.length; k++) {
                assertTrue(slhAccepts(v.pq[k].pk, "", v.pq[k].digest, v.pq[k].sigDet), v.id);
            }
        }
    }

    /// @notice Every wrong-domain signature is rejected on the possession digest with the empty context, and is a
    /// genuine signature in its own domain: a pure one verifies on the message it signed, a context one with its
    /// context. A family entry signed exactly wrap(account, keccak256(typehash || words)).
    /// @dev The curve family file is recomputed here from the formulas of the kit: when one of them changes, this
    /// test fails and the file must be regenerated.
    function test_vectors_negatives_wrongOnTheDigest_genuineInTheirDomain() public view {
        _checkNegatives("pqa-negatives-n3-mask0001.json", "n3-mask0001", 0, 15);
        _checkNegatives("pqa-negatives-n4-mask0101.json", "n4-mask0101", 2, 4);
        _checkNegatives("pqa-cross-curve-n3-mask0001.json", "n3-mask0001", 0, 6);
    }

    function _checkNegatives(string memory file, string memory base, uint8 index, uint256 count) private view {
        PqCase memory v = loadCase(base);
        PqProof memory q = _proofAt(v, index);
        PqNegative[] memory list = loadNegatives(file);
        assertEq(list.length, count, string.concat(file, ": cases"));
        for (uint256 i = 0; i < list.length; i++) {
            PqNegative memory x = list[i];
            string memory label = string.concat(file, " ", x.id);
            assertFalse(slhAccepts(q.pk, "", q.digest, x.sig), string.concat(label, ": valid under the proof key"));
            // Only the stranger carries another key: its signature is valid on the possession digest under that key.
            assertEq(x.pk != q.pk, strEq(x.id, "stranger"), string.concat(label, ": signing key"));
            assertEq(slhAccepts(x.pk, "", q.digest, x.sig), x.pk != q.pk, string.concat(label, ": own key verdict"));
            if (strEq(x.mode, "pure")) {
                assertTrue(slhAccepts(x.pk, "", x.signed, x.sig), string.concat(label, ": not genuine"));
            } else if (strEq(x.mode, "context")) {
                assertTrue(slhAccepts(x.pk, "glaux", x.signed, x.sig), string.concat(label, ": not genuine"));
                assertEq(x.signed, q.digest, string.concat(label, ": context case signs the possession digest"));
            } else {
                assertTrue(strEq(x.mode, "prehash"), string.concat(label, ": unknown mode"));
                assertEq(x.signed, q.digest, string.concat(label, ": pre-hash case signs the possession digest"));
            }
            if (bytes(x.family).length != 0) {
                assertEq(familyDigest(x.family, x.account, x.words), x.signed, string.concat(label, ": family digest"));
                assertTrue(x.signed != q.digest, string.concat(label, ": the family digest is the possession digest"));
                assertFalse(
                    slhAccepts(q.pk, "", x.signed, q.sigDet), string.concat(label, ": deterministic birth proof")
                );
                assertFalse(slhAccepts(q.pk, "", x.signed, q.sigHedged), string.concat(label, ": hedged birth proof"));
            }
        }
    }

    /// @notice The curve family entries equal the digests of the kit helpers that the account tests sign.
    function test_vectors_crossCurve_matchKitDigests() public view {
        PqCase memory v = loadCase("n3-mask0001");
        PqNegative[] memory list = loadNegatives("pqa-cross-curve-n3-mask0001.json");
        PqNegative memory x = negativeOf(list, "family-birth-same-fields");
        assertEq(x.signed, birthDigest(v.c, 0, v.keyIds[0]), "birth digest, fingerprint as subject");
        x = negativeOf(list, "family-birth-slot");
        assertEq(x.signed, birthDigest(v.c, 0, v.slotHashes[0]), "birth digest of slot 0");
        x = negativeOf(list, "family-message");
        assertEq(
            x.signed,
            messageDigest(v.account, uint256(x.words[0]), x.words[1], uint40(uint256(x.words[2]))),
            "message digest"
        );
        x = negativeOf(list, "family-userop");
        assertEq(x.signed, userOpDigest(v.account, x.words[0], uint40(uint256(x.words[1]))), "userOp digest");
    }

    function _proofAt(PqCase memory v, uint8 index) private pure returns (PqProof memory) {
        for (uint256 k = 0; k < v.pq.length; k++) {
            if (v.pq[k].index == index) return v.pq[k];
        }
        revert("no proof at that position");
    }
}
