// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {Acct, CurveOps} from "../spend/CurveFixture.sol";
import {PublishPathKit, PubChain} from "./PublishPathKit.sol";

/// @notice S-29 on two copies of the same account (spec §5.4 configuration state, §7.4 lazy delivery, §7.9 steps
/// 1-5). Two copies are two state snapshots of the same address on two chain ids: what one copy publishes or applies
/// never reaches the other. Update blocks carry no chain id (spec §7.4), so the blocks signed once apply on both
/// copies; the spend of a bundle is signed for the chain id of its copy.
/// @dev On each copy: an opening of a state the copy has not reached yet, or has left, is BadConfig; the current
/// opening succeeds once, then Duplicate. A publication on one copy does not change PUBLISHED_SLOT of the other. Two
/// branches signed from the same state (two REPLACE with the same updateNonce) are published each on its copy under
/// the same pair; the opening of the other branch is BadConfig.
contract PublishLazyDeliveryTest is PublishPathKit {
    uint256 private constant CHAIN_A = 1;
    uint256 private constant CHAIN_B = 10;

    /// @notice S-29: lazy delivery and branches on two copies; see the contract notice.
    function test_S29_twoCopies_lazyDelivery_oldFutureAndOtherBranchOpenings() public {
        _lazyDelivery();
        _branches();
    }

    // ======================================================================================== lazy delivery

    /// @dev Copy A receives REPLACE, INIT_RESERVE 0 -> 1 and ADD one by one through SEL_CONFIG; copy B receives none,
    /// then all three in one SEL_UPDATE_SPEND.
    function _lazyDelivery() private {
        vm.chainId(CHAIN_A);
        Acct memory a0 = bornReal(3, [uint8(1), 3, 4, 0], 0xD601);
        address acct = a0.addr;
        PubChain memory c = buildChain(
            a0, 0, reqs3(reqReplace(2, 3), reqReserve(), reqAdd(2)), keccak256("glaux.test.publish.lazy-delivery")
        );
        EHashOpening[] memory os = new EHashOpening[](4);
        for (uint256 i = 0; i < 4; i++) {
            os[i] = openingOf(c.models[i]);
        }
        uint256 copyB = vm.snapshotState();

        // Copy A: every update, one by one.
        _copyAt(acct, os, 0, pairKey(0, 0));
        for (uint256 i = 1; i < 4; i++) {
            applyConfig(acct, c.blocks[i - 1], c.models[i]);
            assertEq(publishedOf(acct), pairKey(uint16(i - 1), c.models[i - 1].pqEpoch), "a block moved the slot");
            _copyAt(acct, os, i, pairKey(uint16(i), c.models[i].pqEpoch));
        }
        assertEq(publishedOf(acct), pairKey(3, 1), "copy A: last publication");

        // Copy B: none of the updates; nothing of copy A reached it.
        assertTrue(vm.revertToState(copyB), "snapshot not restored");
        vm.chainId(CHAIN_B);
        assertEq(publishedOf(acct), 0, "a publication on copy A changed PUBLISHED_SLOT of copy B");
        _copyAt(acct, os, 0, pairKey(0, 0));

        // Copy B receives the same signed blocks, in order, inside its first bundle.
        applyBundle(acct, c, spendOn(c.models[3], CurveOps.noCalls(), nonceAt(acct)));
        assertEq(publishedOf(acct), pairKey(0, 0), "the bundle moved PUBLISHED_SLOT of copy B");
        _copyAt(acct, os, 3, pairKey(3, 1));
    }

    /// @dev On a copy whose current opening is os[cur]: every other opening of the chain (reached and left, or not
    /// reached yet) is BadConfig; the current one succeeds once with `key`, then Duplicate from another caller; the
    /// other openings stay BadConfig after the publication.
    function _copyAt(address acct, EHashOpening[] memory os, uint256 cur, uint256 key) private {
        _othersRejected(acct, os, cur);
        publishDirectOk(acct, os[cur], CALLER, cur % 2 == 0 ? PUB_VALUE : 0, key);
        publishDirectRejects(acct, os[cur], address(this), errDuplicate());
        publishDirectRejects(acct, os[cur], acct, errDuplicate());
        _othersRejected(acct, os, cur);
        assertEq(publishedOf(acct), key, "PUBLISHED_SLOT after the publication of the current state");
    }

    function _othersRejected(address acct, EHashOpening[] memory os, uint256 cur) private {
        for (uint256 j = 0; j < os.length; j++) {
            if (j == cur) continue;
            publishDirectRejects(acct, os[j], CALLER, errBadConfig());
        }
    }

    // ============================================================================================= branches

    /// @dev From the birth state, branch 1 replaces slot 2 by one key and branch 2 by another, both for updateNonce
    /// 1. Copy A applies branch 1 through SEL_CONFIG, copy B applies branch 2 through SEL_UPDATE_SPEND.
    function _branches() private {
        vm.chainId(CHAIN_A);
        Acct memory a0 = bornReal(4, [uint8(3), 4, 2, 1], 0xD602);
        address acct = a0.addr;
        PubChain memory one = buildChain(a0, 0, reqs1(reqReplace(2, 3)), keccak256("glaux.test.publish.branch-1"));
        PubChain memory two = buildChain(a0, 0, reqs1(reqReplace(2, 4)), keccak256("glaux.test.publish.branch-2"));
        assertTrue(one.models[1].c != two.models[1].c, "fixture: the two branches are the same configuration");
        EHashOpening memory birth = openingOf(a0);
        EHashOpening memory o1 = openingOf(one.models[1]);
        EHashOpening memory o2 = openingOf(two.models[1]);
        uint256 copyB = vm.snapshotState();

        // Copy A: branch 1.
        applyConfig(acct, one.blocks[0], one.models[1]);
        _branchAt(acct, o1, o2, birth);

        // Copy B: branch 2, under the same pair (1, 0).
        assertTrue(vm.revertToState(copyB), "snapshot not restored");
        vm.chainId(CHAIN_B);
        assertEq(publishedOf(acct), 0, "a publication on copy A changed PUBLISHED_SLOT of copy B");
        applyBundle(acct, two, spendOn(two.models[1], CurveOps.noCalls(), nonceAt(acct)));
        _branchAt(acct, o2, o1, birth);
    }

    /// @dev The own branch is published once under the key (1, 0), then Duplicate; the other branch and the birth
    /// opening are BadConfig before and after.
    function _branchAt(address acct, EHashOpening memory own, EHashOpening memory other, EHashOpening memory birth)
        private
    {
        publishDirectRejects(acct, other, CALLER, errBadConfig());
        publishDirectRejects(acct, birth, CALLER, errBadConfig());
        publishDirectOk(acct, own, CALLER, PUB_VALUE, pairKey(1, 0));
        publishDirectRejects(acct, own, address(this), errDuplicate());
        publishDirectRejects(acct, other, address(this), errBadConfig());
        publishDirectRejects(acct, birth, address(this), errBadConfig());
        assertEq(publishedOf(acct), pairKey(1, 0), "PUBLISHED_SLOT of the branch");
    }
}
