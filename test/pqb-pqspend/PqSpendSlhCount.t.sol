// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 4 real verifications per test (two deliveries of one pair), none in setUp.
//
// Count of the SLH verifications of each positive, on a second delivery of the same bytes from the same snapshot:
// both legs verified once each on d_PQSPEND, two calls to the verifier in total (spec §6.2: conditions (1)-(4), then
// the two signatures in the order a, b). Effects are read with vm.record/vm.accesses; no state diff is recorded
// around a real verification.

import {PqSpendBase} from "./PqSpendBase.sol";

contract PqSpendSlhCountTest is PqSpendBase {
    function _twice(Case memory k, string memory label) internal {
        uint256 snap = vm.snapshotState();
        spendAccepted(k, string.concat(label, ", first delivery"));
        vm.revertToState(snap);
        bytes32 d = digestOf(k);
        expectLeg(k.wire, LEG_A, d, 1);
        expectLeg(k.wire, LEG_B, d, 1);
        expectNextCount(2);
        spendAccepted(k, string.concat(label, ", second delivery"));
    }

    function test_PQSPEND_7_slhCount_noCalls() public {
        _twice(installPostMigra(V5_CALLS0, SPEND_STEP, 0), "count 0");
    }

    function test_PQSPEND_7_slhCount_oneCall() public {
        _twice(installPostMigra(V5_CALLS1, SPEND_STEP, 0), "count 1");
    }

    function test_PQSPEND_7_slhCount_twoCalls() public {
        _twice(installPostMigra(V5_CALLS2, SPEND_STEP, 0), "count 2");
    }

    function test_PQSPEND_7_slhCount_otherChain() public {
        _twice(installPostMigra(V5_OTHER_CHAIN_CALLS1, SPEND_STEP, 0), "chain 31338");
    }

    function test_PQSPEND_7_slhCount_twoFingerprints() public {
        _twice(installPostMigra(V1_M2, SPEND_STEP, 0), "fingerprints at 0 and 1 only");
    }

    function test_PQSPEND_7_slhCount_nonceMaxMinusOne_synthetic() public {
        _twice(installPostMigra(V13_NONCE, 0, NONCE_MAX - 1), "nonce 2^40 - 2");
    }

    function test_PQSPEND_7_slhCount_atValidUntil() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        vm.warp(k.validUntil);
        _twice(k, "TIMESTAMP = validUntil");
    }
}
