// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {ECall, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase, PqProof} from "./PqaKit.sol";

/// @notice Native births through GlauxEntry with real SLH possession proofs: n = 3 and n = 4, m = 1 to 4, every
/// single position at m = 1, with deterministic and with hedged signatures.
/// @dev Spec §5.8, lines 1426-1428 and steps 7-8 (lines 1470-1475); §6.1, lines 1643-1646 (the contract accepts
/// hedged and deterministic signatures) and 1652-1653 (every non-zero fingerprint needs its birth proof); §11.1 /// (line 3088: the fourth PQ position is valid at n = 3; a birth with m = 0/1 is positive with every proof); §11.3
/// S-23 (lines 3324-3326), I-09 (lines 3401-3405) and IR1-T01 (line 3524). The verifier is the real one, with the
/// code hash of the lock (line 1476). Every check of a success: the factory return, the address from the public
/// data, PQ_ROOT_SLOT, STATE_SLOT = withCommitment(ANCHORED, c), the single Configured event, and one verification
/// per installed fingerprint on its exact possession digest.
contract PqaBirthPositiveTest is PqaKit {
    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    // ---------------------------------------------------------------------------------------------- n = 3

    /// @notice m = 1 at position 0: [k, 0, 0, 0] with the proof of k (spec S-23, line 3326).
    function test_S23_birth_n3_m1_position0_deterministic() public {
        _born("n3-mask0001", false);
    }

    function test_S23_birth_n3_m1_position0_hedged() public {
        _born("n3-mask0001", true);
    }

    /// @notice m = 1 at the fourth PQ position with three curve slots (spec line 3088).
    function test_F11_birth_n3_m1_position3_deterministic() public {
        _born("n3-mask1000", false);
    }

    function test_F11_birth_n3_m1_position3_hedged() public {
        _born("n3-mask1000", true);
    }

    function test_S23_birth_n3_m2_positions13_deterministic() public {
        _born("n3-mask1010", false);
    }

    function test_S23_birth_n3_m2_positions13_hedged() public {
        _born("n3-mask1010", true);
    }

    function test_S23_birth_n3_m3_positions012_deterministic() public {
        _born("n3-mask0111", false);
    }

    function test_S23_birth_n3_m3_positions012_hedged() public {
        _born("n3-mask0111", true);
    }

    function test_S23_birth_n3_m4_deterministic() public {
        _born("n3-mask1111", false);
    }

    function test_S23_birth_n3_m4_hedged() public {
        _born("n3-mask1111", true);
    }

    // ---------------------------------------------------------------------------------------------- n = 4

    function test_S23_birth_n4_m1_position1_deterministic() public {
        _born("n4-mask0010", false);
    }

    function test_S23_birth_n4_m1_position1_hedged() public {
        _born("n4-mask0010", true);
    }

    function test_S23_birth_n4_m1_position2_deterministic() public {
        _born("n4-mask0100", false);
    }

    function test_S23_birth_n4_m1_position2_hedged() public {
        _born("n4-mask0100", true);
    }

    function test_S23_birth_n4_m2_positions02_deterministic() public {
        _born("n4-mask0101", false);
    }

    function test_S23_birth_n4_m2_positions02_hedged() public {
        _born("n4-mask0101", true);
    }

    function test_S23_birth_n4_m3_positions013_deterministic() public {
        _born("n4-mask1011", false);
    }

    function test_S23_birth_n4_m3_positions013_hedged() public {
        _born("n4-mask1011", true);
    }

    function test_S23_birth_n4_m4_deterministic() public {
        _born("n4-mask1111", false);
    }

    function test_S23_birth_n4_m4_hedged() public {
        _born("n4-mask1111", true);
    }

    // ------------------------------------------------------------------------------------------- mixed proofs

    /// @notice Each proof may be hedged or deterministic on its own: the birth with m = 4 succeeds with alternating
    /// signatures (spec §6.1, lines 1645-1646: the contract accepts both and cannot tell them apart).
    function test_S23_birth_n4_m4_mixedSignatures() public {
        PqCase memory v = loadCase("n4-mask1111");
        BBirth memory b = curveBirth(v);
        bytes memory tail;
        for (uint256 k = 0; k < v.pq.length; k++) {
            PqProof memory q = v.pq[k];
            tail = bytes.concat(tail, abi.encodePacked(q.index, q.pk, k % 2 == 0 ? q.sigHedged : q.sigDet));
        }
        b.segment = bytes.concat(b.segment, tail);
        expectNativeBirth(b, 0, "n4 m4 mixed");
    }

    /// @notice The value sent with the native birth is credited to the born account (spec §5.8, lines 1528-1530).
    function test_S23_birth_withValue_credited() public {
        BBirth memory b = pqBirth(loadCase("n3-mask1010"), true);
        expectNativeBirth(b, 0.37 ether, "n3 m2 with value");
        assertEq(b.acct.balance, 0.37 ether, "credited value");
    }

    /// @notice initialize called directly on a clone created through Nick gives the same state and event as the
    /// native path (spec §5.8, lines 1543-1544: the complete birth stays available on a bare clone).
    function test_S23_birth_directInitialize_onNickClone() public {
        string[2] memory ids = ["n3-mask0111", "n4-mask0101"];
        for (uint256 i = 0; i < ids.length; i++) {
            BBirth memory b = pqBirth(loadCase(ids[i]), i == 0);
            expectBorn(b, ids[i]);
            assertBornState(b, ids[i]);
        }
    }

    // ------------------------------------------------------------------------------------------------ helper

    /// @dev The birth of vector `id`, checked on every observable: address from the public data (the vector's
    /// account is checked against create2 of the recomputed c), the state of step 8, the event, and I-09: exactly
    /// one verifyPure(pk, "", digest, sig) STATICCALL per fingerprint, in increasing position, on the 32 bytes of the
    /// possession digest with the empty context (spec §5.8, lines 1470-1471 and 1503-1507).
    function _born(string memory id, bool hedged) private {
        PqCase memory v = loadCase(id);
        BBirth memory b = pqBirth(v, hedged);
        assertEq(b.c, v.c, "c from the public data");
        assertEq(b.acct, v.account, "address from the public data");
        assertEq(b.acct.code.length, 0, "setup: account absent");
        assertEq(b.segment.length, openingLength(v.n) + _curveLength(b) + PQ_SIG_LENGTH * v.pq.length, "segment length");

        startDiff();
        expectNativeBirth(b, 0, string.concat(id, hedged ? " hedged" : " deterministic"));
        Vm.AccountAccess[] memory accesses = stopDiff();

        assertEq(pqRootOf(b.acct), v.pqRoot, "PQ_ROOT_SLOT equals the vector root");
        assertTrue(pqRootOf(b.acct) != bytes32(0), "root of a non-empty vector is not zero");
        assertEq(stateOf(b.acct), withCommitment(ANCHORED, v.c), "STATE_SLOT = withCommitment(ANCHORED, c)");
        assertEq(stateOf(b.acct) & (ANCHORED | ROTATED), ANCHORED | ROTATED, "ANCHORED and ROTATED");
        _assertPossession(accesses, v, hedged);
        _spendAfterBirth(b, v.pqRoot);
    }

    function _spendAfterBirth(BBirth memory b, bytes32 root) private {
        uint40 until = uint40(block.timestamp + 1 days);
        bytes32 calls = GlauxRef.callsHash(new ECall[](0));
        VoteOp memory v = spendVote(b.acct, block.chainid, uint64(0), until, calls);
        bytes memory data = abi.encodePacked(SEL_SPEND, sigPrefix(b, 0, 1, until, v), uint8(0));
        vm.recordLogs();
        callOkValue(b.acct, 0, data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "one Executed");
        assertEq(logs[0].emitter, b.acct, "Executed emitter");
        assertEq(logs[0].topics, _digestTopic(v.digest), "Executed digest");
        assertEq(logs[0].data.length, 0, "Executed data");
        assertEq(stateOf(b.acct), birthWord(b.c) + 1, "spend nonce");
        assertEq(pqRootOf(b.acct), root, "spend preserves the root");
    }

    function _digestTopic(bytes32 d) private pure returns (bytes32[] memory topics) {
        topics = new bytes32[](1);
        topics[0] = d;
    }

    function _curveLength(BBirth memory b) private pure returns (uint256 len) {
        for (uint256 j = 0; j < b.n; j++) {
            len += b.proofs[j].length;
        }
    }

    /// @dev I-09 on the trace: the m calls to the verifier carry, in order, the key, the empty context, the
    /// possession digest and the signature of each installed fingerprint, and the verifier accepts each of them.
    function _assertPossession(Vm.AccountAccess[] memory accesses, PqCase memory v, bool hedged) private view {
        VerifyCall[] memory calls = verifierCalls(accesses);
        assertEq(calls.length, v.pq.length, "I-09: one verification per installed fingerprint");
        for (uint256 k = 0; k < v.pq.length; k++) {
            PqProof memory q = v.pq[k];
            bytes memory sig = hedged ? q.sigHedged : q.sigDet;
            assertEq(calls[k].pk, abi.encodePacked(q.pk), "I-09: verified key");
            assertEq(keccak256(calls[k].pk), v.keyIds[q.index], "I-09: the key hashes to the installed fingerprint");
            assertEq(calls[k].ctx.length, 0, "I-09: empty context");
            assertEq(calls[k].m, abi.encodePacked(pqDigest(v.c, q.index, q.keyId)), "I-09: exact possession digest");
            assertEq(calls[k].sig, sig, "I-09: verified signature");
            assertTrue(slhAccepts(q.pk, "", q.digest, sig), "I-09: the verifier accepts that call");
        }
    }
}
