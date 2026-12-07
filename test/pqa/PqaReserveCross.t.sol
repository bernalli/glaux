// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp, reserveVoteOp} from "../lib/Vote.sol";
import {BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice V-19 between the birth possession family and the reserve addition family: a genuine birth possession
/// signature offered as the proof of a reserve addition (INIT_RESERVE, op 4) is BadAuth.
/// @dev Spec §5.7; §6.2 (reserve additions: a well-formed proof on another account,
/// roots, configuration digest, index or keyId is BadAuth); §7.4; §11.2;
/// no reuse from birth proofs. The opposite direction, a reserve family signature offered as a
/// birth possession proof, is in PqaStep7.
///
/// The account under test is born without fingerprints from the curve keys of the vector, then receives a
/// configuration block 0 -> 1 that adds the fingerprint of the vector at position 0. The two curve votes are signed
/// here on the configuration digest; the proof is one of the two birth possession signatures of the vector. Because
/// a refused curve vote is BadAuth too, the cause is isolated on the trace: the account reached the verifier exactly
/// once, with the reserve addition digest computed here from the specification, and the verifier refuses the
/// signature on that digest while it accepts it on the birth possession digest it was made for.
contract PqaReserveCrossTest is PqaKit {
    uint8 private constant INIT_RESERVE = 4;

    struct Cross {
        BBirth plain;
        BBirth born;
        bytes32 pk;
        bytes32 keyId;
        bytes32 digestBorn;
        bytes sigBorn;
        bytes32 digestAligned;
        bytes sigAligned;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    function _load() private view returns (Cross memory x) {
        string memory json = readPinned("pqa-reserve-cross.json");
        PqCase memory v;
        v.n = uint8(vm.parseJsonUint(json, ".n"));
        v.curveSeed = vm.parseJsonBytes32(json, ".curveSeed");
        uint256[] memory kinds = vm.parseJsonUintArray(json, ".kinds");
        for (uint256 j = 0; j < v.n; j++) {
            v.kinds[j] = uint8(kinds[j]);
        }
        x.pk = vm.parseJsonBytes32(json, ".pk");
        x.keyId = vm.parseJsonBytes32(json, ".keyId");
        assertEq(keccak256(abi.encodePacked(x.pk)), x.keyId, "vector: keyId = keccak256(pk)");
        x.plain = curveBirth(v);
        v.keyIds[0] = x.keyId;
        v.pqEpoch = 1;
        x.born = curveBirth(v);
        assertEq(x.plain.c, vm.parseJsonBytes32(json, ".plain.c"), "vector: c without fingerprints");
        assertEq(x.plain.acct, vm.parseJsonAddress(json, ".plain.account"), "vector: account without fingerprints");
        assertEq(x.born.c, vm.parseJsonBytes32(json, ".born.c"), "vector: c with the fingerprint");
        assertEq(x.born.acct, vm.parseJsonAddress(json, ".born.account"), "vector: account with the fingerprint");
        x.digestBorn = vm.parseJsonBytes32(json, ".digestBorn");
        x.sigBorn = vm.parseJsonBytes(json, ".sigBorn");
        x.digestAligned = vm.parseJsonBytes32(json, ".digestAligned");
        x.sigAligned = vm.parseJsonBytes(json, ".sigAligned");
        assertEq(x.digestBorn, pqDigest(x.born.c, 0, x.keyId), "vector: possession digest of the born opening");
        assertEq(x.digestAligned, pqDigest(x.plain.c, 0, x.keyId), "vector: possession digest on the plain account");
    }

    /// @notice The two signatures are genuine birth possession signatures, and neither is valid on the reserve
    /// addition digest of the block that the next test sends.
    function test_V19_reserveCross_vectorSignaturesAreBirthPossessionSignatures() public view {
        Cross memory x = _load();
        assertTrue(slhAccepts(x.pk, "", x.digestBorn, x.sigBorn), "the birth possession signature of the born opening");
        assertTrue(slhAccepts(x.pk, "", x.digestAligned, x.sigAligned), "the possession-family signature");
        (, bytes32 reserveDigest) = _digests(x, keccak256("glaux.pqa.reserve.salt"));
        assertFalse(slhAccepts(x.pk, "", reserveDigest, x.sigBorn), "valid as a reserve proof");
        assertFalse(slhAccepts(x.pk, "", reserveDigest, x.sigAligned), "valid as a reserve proof");
    }

    /// @notice On the account born without fingerprints, the block 0 -> 1 with a birth possession signature as its
    /// ReserveProof is BadAuth, for the signature made for the born opening and for the one made for this very
    /// account, commitment, position and fingerprint under the birth possession typehash. Nothing changes.
    function test_V19_birthPossessionSignatureAsReserveProof_badAuth() public {
        Cross memory x = _load();
        expectNativeBirth(x.plain, 0, "account without fingerprints");
        bytes32 newSalt = keccak256("glaux.pqa.reserve.salt");
        (VoteOp memory configVote_, bytes32 reserveDigest) = _digests(x, newSalt);

        bytes[2] memory sigs = [x.sigBorn, x.sigAligned];
        for (uint256 i = 0; i < sigs.length; i++) {
            bytes memory data = _block(x, configVote_, newSalt, sigs[i]);
            uint256[4] memory slots = snapshotSlots(x.plain.acct);
            vm.recordLogs();
            startDiff();
            (bool ok, bytes memory ret) = x.plain.acct.call(data);
            Vm.AccountAccess[] memory accesses = stopDiff();
            assertFalse(ok, "birth possession signature accepted as a reserve proof");
            assertEq(ret, errBadAuth(), "revert data");
            assertNoLogs(vm.getRecordedLogs());
            assertSlotsUnchanged(x.plain.acct, slots);

            VerifyCall[] memory calls = verifierCalls(accesses);
            assertEq(calls.length, 1, "the account reached the verifier once: the curve votes passed");
            assertEq(calls[0].pk, abi.encodePacked(x.pk), "verified key");
            assertEq(calls[0].ctx.length, 0, "empty context");
            assertEq(calls[0].m, abi.encodePacked(reserveDigest), "verified on the reserve addition digest");
            assertEq(calls[0].sig, sigs[i], "verified signature");
        }
        assertEq(pqRootOf(x.plain.acct), bytes32(0), "PQ root");
    }

    /// @notice The signature of the born opening is accepted where it belongs: the birth of that opening succeeds
    /// with it. The same bytes are then refused as a reserve proof (the test above).
    function test_V19_reserveCross_sameSignatureGivesBirthToItsOwnOpening() public {
        Cross memory x = _load();
        x.born.segment = bytes.concat(x.born.segment, abi.encodePacked(uint8(0), x.pk, x.sigBorn));
        expectNativeBirth(x.born, 0, "birth of the born opening");
        assertEq(pqRootOf(x.born.acct), GlauxRef.pqRoot(1, x.born.h.keyIds), "installed root");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev The configuration digest of the block (spec §5.7, line 1375; §7.4, lines 2186-2190): next updateNonce 1,
    /// op 4, index 0, subject = the new PQ root (epoch 1, the fingerprint at position 0), newSalt; and the reserve
    /// addition digest (spec line 1383; §7.4, line 2196): the configuration digest, the old root 0, the new root,
    /// position 0 and the fingerprint.
    function _digests(Cross memory x, bytes32 newSalt)
        private
        pure
        returns (VoteOp memory configVote_, bytes32 reserveDigest)
    {
        bytes32 newRoot = GlauxRef.pqRoot(1, x.born.h.keyIds);
        configVote_ =
            reserveVoteOp(x.plain.acct, uint16(1), uint8(0), newRoot, newSalt, bytes32(0), uint32(1), x.born.h.keyIds);
        reserveDigest = wrapFor(
            x.plain.acct,
            keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, configVote_.digest, bytes32(0), newRoot, uint8(0), x.keyId))
        );
    }

    /// @dev SEL_CONFIG || UpdateBlock for op 4 (spec §5.6, line 1304): CurveOpening || CurveSig || CurveSig || op(1)
    /// || index(1) = 0 || oldPqRoot = 0 || oldSalt = 0 || newSalt || PqOpeningOld(132) = epoch 0 and the null vector
    /// || newKeyIds(128) || ReserveProofs = one PqSig at position 0. Slots 0 and 1 sign the configuration digest.
    function _block(Cross memory x, VoteOp memory configVote_, bytes32 newSalt, bytes memory sig)
        private
        pure
        returns (bytes memory)
    {
        BBirth memory b = x.plain;
        bytes memory head = abi.encodePacked(
            SEL_CONFIG,
            curveOpeningOf(b, 0, 1),
            signVote(b, 0, configVote_),
            signVote(b, 1, configVote_),
            INIT_RESERVE,
            uint8(0),
            bytes32(0),
            bytes32(0),
            newSalt
        );
        // PqOpeningOld: epoch 0 and four null fingerprints, 132 zero bytes.
        bytes memory openingOld = new bytes(132);
        bytes32[4] memory w = x.born.h.keyIds;
        bytes memory tail =
            bytes.concat(openingOld, abi.encodePacked(w[0], w[1], w[2], w[3]), abi.encodePacked(uint8(0), x.pk, sig));
        return bytes.concat(head, tail);
    }
}
