// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ECall, EHashOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {Acct, SpendOp, CurveOps} from "../spend/CurveFixture.sol";
import {
    PublishPathKit,
    PublishStateRecorder,
    PublishRevertTarget,
    PubBlock,
    PubChain,
    BlockReq
} from "./PublishPathKit.sol";

/// @notice Real native spends and SEL_UPDATE_SPEND bundles reject nested publication under LOCK.
/// An execute4337 batch runs unlocked and can publish. Every account is born through initialize and advances through
/// signed operations and publications.
/// @dev Expected outcomes come from spec §5.4 (publication slot and key), §5.5 (write whitelist), §7.1 (the spend
/// writes (st + 1) | LOCK, runs its calls, then writes st + 1; a failing call reverts the spend with its own data),
/// §7.9 steps 1-5 and §7.10. A rejection is checked on the exact revert data, the five slots and the balances. The
/// log recorder also keeps the logs of reverted frames, so the logs of a rejected call are checked through the
/// reverted frame of the call into the account.
contract PublishRealPathsTest is PublishPathKit {
    /// @dev Keys of spec §5.4 written out: (updateNonce 1, pqEpoch 0), (2, 1), (2, 2).
    uint256 private constant KEY_U1_E0_LIT = 0x1000100000000;
    uint256 private constant KEY_U2_E1_LIT = 0x1000200000001;
    uint256 private constant KEY_U2_E2_LIT = 0x1000200000002;

    /// @dev Signed minCallGas of every call built in this file, the value CurveOps.oneCall uses. Far below the gas
    /// the test frames carry, so the pre-call gas check always passes and each case still tests what it names.
    uint32 private constant CALL_GAS = 1_000_000;

    /// @dev Revert data of the failing call: 37 bytes, not word-aligned.
    bytes private constant REVERT_REASON =
        hex"5c0ffee0000000000000000000000000000000000000000000000000000000000000002aff";

    // ===================================================================== publication inside a native spend

    /// @notice A recorder sees LOCK before nested publication returns BadState. The spend and recorder effects
    /// roll back at either inner call value. A subsequent unlocked publication succeeds.
    function test_PUBLISH_insideRealSpend_lockOn_revertsAndRollsBack() public {
        Acct memory a = bornReal(3, [uint8(3), 4, 1, 0], 0xB101);
        _lockedPublish(a, 0);
        _lockedPublish(a, PUB_VALUE);
        publishDirectOk(a.addr, openingOf(a), CALLER, PUB_VALUE, KEY_BIRTH_LIT);
    }

    function _lockedPublish(Acct memory a, uint256 innerValue) private {
        EHashOpening memory h = openingOf(a);
        uint256 st = stateOf(a.addr);
        assertEq(st, birthWord(a.c), "setup: not the birth state");
        assertEq(publishedOf(a.addr), 0, "setup: already published");
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(address(recorder), 0, CALL_GAS, abi.encodeCall(PublishStateRecorder.observe, ()));
        cs[1] = ECall(a.addr, innerValue, CALL_GAS, publishData(h));
        bytes memory data = CurveOps.encodeSpend(spendOn(a, cs, nonceAt(a.addr)));
        uint256[5] memory before = snap5(a.addr);

        vm.recordLogs();
        startDiff();
        rejectExact(a.addr, address(this), 0, data, errBadState());
        VmSafe.AccountAccess[] memory d = stopDiff();
        assertEq(vm.getRecordedLogs().length, 0, "rejected spend logged");
        assertSnap5(a.addr, before);
        _assertLockedSpendRollback(d, a.addr, st);
        _assertSelfPublishCalls(d, a.addr, cs[1].data, innerValue, true, 1);
    }

    /// @dev Both the spend's lock write and the recorder's observation are present in the reverted trace.
    function _assertLockedSpendRollback(VmSafe.AccountAccess[] memory d, address acct, uint256 st) private view {
        uint256 stateWrites;
        uint256 observations;
        uint256 locked = (st + 1) | LOCK;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.StorageAccess[] memory s = d[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (!s[k].isWrite) continue;
                if (s[k].account == acct) {
                    assertTrue(s[k].reverted, "spend write survived");
                    assertEq(s[k].slot, bytes32(STATE_SLOT), "spend attempted a write outside STATE_SLOT");
                    assertEq(uint256(s[k].previousValue), st, "previous state");
                    assertEq(uint256(s[k].newValue), locked, "locked spend state");
                    stateWrites++;
                } else if (s[k].account == address(recorder) && s[k].slot == bytes32(0)) {
                    assertTrue(s[k].reverted, "recorder write survived");
                    assertEq(uint256(s[k].newValue), locked, "state observed before the nested publication");
                    observations++;
                }
            }
        }
        assertTopFrameReverted(d, acct);
        assertEq(stateWrites, 1, "writes of STATE_SLOT");
        assertEq(observations, 1, "recorder observations");
        assertEq(recorder.calls(), 0, "recorder call counter survived");
        assertEq(recorder.seen(), 0, "recorder observation survived");
    }

    // ================================================================== LOCK precedes the duplicate marker

    /// @notice An already published opening returns BadState inside a real spend and Duplicate when unlocked.
    /// The spend without the nested call applies. Exercise birth and the state after a real REPLACE.
    function test_PUBLISH_lockPrecedesDuplicateInsideRealSpend() public {
        Acct memory a = bornReal(3, [uint8(4), 3, 2, 0], 0xB201);
        publishDirectOk(a.addr, openingOf(a), CALLER, 0, KEY_BIRTH_LIT);
        _publishedStateInSpend(a);

        Acct memory b = bornReal(4, [uint8(3), 4, 1, 2], 0xB202);
        PubChain memory c = buildChain(b, 0, reqs1(reqReplace(2, 3)), keccak256("glaux.test.publish.duplicate"));
        applyConfig(b.addr, c.blocks[0], c.models[1]);
        publishDirectOk(b.addr, openingOf(c.models[1]), address(this), PUB_VALUE, KEY_U1_E0_LIT);
        _publishedStateInSpend(c.models[1]);
    }

    function _publishedStateInSpend(Acct memory a) private {
        EHashOpening memory h = openingOf(a);
        bytes memory publication = publishData(h);
        uint64 nonce = nonceAt(a.addr);
        bytes memory data = CurveOps.encodeSpend(spendOn(a, CurveOps.oneCall(a.addr, 0, publication), nonce));
        uint256[5] memory before = snap5(a.addr);
        vm.recordLogs();
        startDiff();
        rejectExact(a.addr, address(this), 0, data, errBadState());
        rejectExact(a.addr, CALLER, PUB_VALUE, data, errBadState());
        VmSafe.AccountAccess[] memory d = stopDiff();
        assertEq(vm.getRecordedLogs().length, 0, "a rejected spend logged");
        assertSnap5(a.addr, before);
        assertEq(nonceAt(a.addr), nonce, "nonce moved");
        assertNoWrites(d, a.addr);
        _assertSelfPublishCalls(d, a.addr, publication, 0, true, 2);
        (uint256 tried,) = publishedWrites(d, a.addr);
        assertEq(tried, 0, "a locked publication tried to write PUBLISHED_SLOT");
        publishDirectRejects(a.addr, h, CALLER, errDuplicate());

        SpendOp memory control = spendOn(a, CurveOps.noCalls(), nonce);
        vm.recordLogs();
        applySpend(a.addr, control);
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), a.addr);
        assertEq(logs.length, 1, "control: account logs");
        assertExecuted(logs[0], a.addr, control.digest);
    }

    // ============================================================== a later call reverts: the marker rolls back

    /// @notice An unlocked execute4337 batch publishes before a later call reverts. The marker write and log roll
    /// back at either call value. Exercise an empty marker at birth and an earlier key after REPLACE.
    function test_PUBLISH_insideExecute4337_laterCallReverts_markerRolledBack() public {
        Acct memory a = bornReal(3, [uint8(2), 4, 3, 0], 0xB301);
        _rolledBack(a, 0, KEY_BIRTH_LIT);

        Acct memory b = bornReal(4, [uint8(3), 1, 4, 2], 0xB302);
        publishDirectOk(b.addr, openingOf(b), CALLER, PUB_VALUE, KEY_BIRTH_LIT);
        PubChain memory c = buildChain(b, 0, reqs1(reqReplace(0, 4)), keccak256("glaux.test.publish.rollback"));
        applyConfig(b.addr, c.blocks[0], c.models[1]);
        _rolledBack(c.models[1], KEY_BIRTH_LIT, KEY_U1_E0_LIT);
    }

    function _rolledBack(Acct memory a, uint256 startSlot, uint256 currentKey) private {
        assertEq(publishedOf(a.addr), startSlot, "setup: PUBLISHED_SLOT at the start");
        EHashOpening memory h = openingOf(a);
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(a.addr, 0, CALL_GAS, publishData(h));
        cs[1] = ECall(address(reverter), 0, CALL_GAS, abi.encodeCall(PublishRevertTarget.revertWith, (REVERT_REASON)));
        bytes memory data = GlauxEncoder.opExec4337(a.c, updateNonceAt(a.addr), cs);
        uint256[5] memory before = snap5(a.addr);
        _rolledBackOnce(a.addr, h, data, 0);
        _rolledBackOnce(a.addr, h, data, PUB_VALUE);
        assertSnap5(a.addr, before);
        publishDirectOk(a.addr, h, CALLER, PUB_VALUE, currentKey);
        before[4] = currentKey;
        vm.recordLogs();
        rejectExact(a.addr, ENTRYPOINT, 0, data, errDuplicate());
        assertEq(vm.getRecordedLogs().length, 0, "a batch with a duplicate publication logged");
        assertSnap5(a.addr, before);
        publishDirectRejects(a.addr, h, address(this), errDuplicate());
    }

    function _rolledBackOnce(address acct, EHashOpening memory h, bytes memory data, uint256 value) private {
        uint256 balance = acct.balance;
        vm.deal(ENTRYPOINT, ENTRYPOINT.balance + value);
        uint256 callerBalance = ENTRYPOINT.balance;
        vm.recordLogs();
        startDiff();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        _assertMarkerRolledBack(stopDiff(), acct);
        assertFalse(ok, "the batch applied although a later call reverted");
        assertEq(ret, REVERT_REASON, "revert data of the failing call not propagated unchanged");
        // The only account log is the Configured of the nested publication, inside the reverted frame.
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), acct);
        assertEq(logs.length, 1, "expected the rolled-back Configured log");
        assertConfigured(logs[0], acct, h);
        assertEq(acct.balance, balance, "account balance changed by a rejected batch");
        assertEq(ENTRYPOINT.balance, callerBalance, "EntryPoint balance changed by a rejected batch");
    }

    /// @dev The nested publication wrote PUBLISHED_SLOT once and the write rolled back with the batch.
    function _assertMarkerRolledBack(VmSafe.AccountAccess[] memory d, address acct) private pure {
        (uint256 tried, uint256 kept) = publishedWrites(d, acct);
        assertEq(tried, 1, "the publication inside the batch did not write PUBLISHED_SLOT");
        assertEq(kept, 0, "the publication write survived the revert");
        assertNoWrites(d, acct);
    }

    // ============================================================ publication inside a SEL_UPDATE_SPEND bundle

    /// @notice LOCK rejects the initial, intermediate and final openings inside a signed bundle and rolls back
    /// its effects. After applying the same blocks with no nested publication, only the final opening can publish.
    function test_UPDSPEND_publishInsideCalls_lockRollsBackBundle() public {
        _bundleCase(reqs1(reqReplace(2, 3)), 0xB401, KEY_U1_E0_LIT);
        _bundleCase(reqs2(reqReplace(2, 4), reqReserve()), 0xB402, KEY_U2_E1_LIT);
        _bundleCase(reqs2(reqReserve(), reqReserve()), 0xB403, KEY_U2_E2_LIT);
    }

    function _bundleCase(BlockReq[] memory reqs, uint256 seed, uint256 keyLit) private {
        Acct memory a = bornReal(3, [uint8(3), 4, 1, 0], seed);
        PubChain memory c = buildChain(a, 0, reqs, keccak256(abi.encode("glaux.test.publish.bundle", seed)));
        Acct memory fin = c.models[reqs.length];
        assertEq(pairKey(uint16(reqs.length), fin.pqEpoch), keyLit, "fixture: key literal of the final state");
        for (uint256 i = 0; i < c.models.length; i++) {
            _bundleLockedOpening(a.addr, c, openingOf(c.models[i]));
        }
        assertEq(publishedOf(a.addr), 0, "a rejected bundle left PUBLISHED_SLOT written");
        _bundleThenPublish(a.addr, c, keyLit);
    }

    function _bundleThenPublish(address acct, PubChain memory c, uint256 key) private {
        Acct memory fin = c.models[c.models.length - 1];
        SpendOp memory sp = spendOn(fin, CurveOps.noCalls(), nonceAt(acct));

        vm.recordLogs();
        applyBundle(acct, c, sp);
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), acct);
        uint256 at = _assertBundleBlockLogs(logs, acct, c.blocks);
        assertEq(logs.length, at + 1, "account logs of the applied bundle");
        assertExecuted(logs[at], acct, sp.digest);
        for (uint256 i = 0; i < c.blocks.length; i++) {
            publishDirectRejects(acct, openingOf(c.models[i]), CALLER, errBadConfig());
        }
        publishDirectOk(acct, openingOf(fin), CALLER, PUB_VALUE, key);
    }

    /// @dev The events of every block in order. Return the next log index.
    function _assertBundleBlockLogs(Vm.Log[] memory logs, address acct, PubBlock[] memory blocks)
        private
        pure
        returns (uint256 at)
    {
        for (uint256 b = 0; b < blocks.length; b++) {
            at = assertBlockLogs(logs, at, acct, blocks[b]);
        }
    }

    function _bundleLockedOpening(address acct, PubChain memory c, EHashOpening memory h) private {
        Acct memory fin = c.models[c.models.length - 1];
        bytes memory publication = publishData(h);
        SpendOp memory sp = spendOn(fin, CurveOps.oneCall(acct, 0, publication), nonceAt(acct));
        bytes memory data = bundleData(c.blocks, sp);
        uint256[5] memory before = snap5(acct);
        _lockedBundleOnce(acct, data, 0, c.blocks, publication);
        _lockedBundleOnce(acct, data, PUB_VALUE, c.blocks, publication);
        assertSnap5(acct, before);
    }

    function _lockedBundleOnce(
        address acct,
        bytes memory data,
        uint256 value,
        PubBlock[] memory blocks,
        bytes memory publication
    ) private {
        vm.recordLogs();
        startDiff();
        rejectExact(acct, address(this), value, data, errBadState());
        VmSafe.AccountAccess[] memory diff = stopDiff();
        assertTopFrameReverted(diff, acct);
        (uint256 tried,) = publishedWrites(diff, acct);
        assertEq(tried, 0, "a locked publication tried to write PUBLISHED_SLOT");
        assertNoWrites(diff, acct);
        _assertSelfPublishCalls(diff, acct, publication, 0, true, 1);
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), acct);
        assertEq(logs.length, _assertBundleBlockLogs(logs, acct, blocks), "logs other than reverted block events");
    }

    function _assertSelfPublishCalls(
        VmSafe.AccountAccess[] memory diff,
        address acct,
        bytes memory publication,
        uint256 value,
        bool reverted,
        uint256 expectedCount
    ) private pure {
        uint256 count;
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory access = diff[i];
            if (access.kind != VmSafe.AccountAccessKind.Call || access.accessor != acct || access.account != acct) {
                continue;
            }
            assertEq(access.data, publication, "nested publication calldata");
            assertEq(access.value, value, "nested publication value");
            assertTrue(access.reverted == reverted, "nested publication frame outcome");
            count++;
        }
        assertEq(count, expectedCount, "nested publication CALL count");
    }

    // ====================================================================== publication inside execute4337

    /// @notice Spec §7.2 and §7.9: execute4337 from the EntryPoint address whose batch publishes the current opening.
    /// On an unpublished state (value 0 and > 0): success, PUBLISHED_SLOT = the key, STATE_SLOT and the other slots
    /// unchanged byte for byte, one committed write. On the published state: exactly Duplicate, five slots unchanged.
    function test_EXEC4337_publishInsideBatch() public {
        Acct memory a = bornReal(4, [uint8(3), 4, 2, 1], 0xB801);
        EHashOpening memory h = openingOf(a);
        bytes memory data =
            GlauxEncoder.opExec4337(a.c, updateNonceAt(a.addr), CurveOps.oneCall(a.addr, 0, publishData(h)));
        uint256 snap = vm.snapshotState();
        _batchPublishes(a.addr, h, data, 0);
        assertTrue(vm.revertToState(snap), "snapshot not restored");
        _batchPublishes(a.addr, h, data, PUB_VALUE);
        _batchDuplicate(a.addr, data);
    }

    function _batchPublishes(address acct, EHashOpening memory h, bytes memory data, uint256 value) private {
        uint256[5] memory expected = snap5(acct);
        expected[4] = KEY_BIRTH_LIT;
        uint256 balance = acct.balance;
        vm.deal(ENTRYPOINT, ENTRYPOINT.balance + value);
        vm.recordLogs();
        startDiff();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        VmSafe.AccountAccess[] memory d = stopDiff();
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), acct);
        if (!ok) assertEq(ret, bytes(""), "execute4337 reverted, success expected");
        assertTrue(ok, "execute4337 reverted, success expected");
        assertEq(ret.length, 0, "execute4337 returned data");
        assertSnap5(acct, expected);
        assertEq(acct.balance, balance + value, "execute4337: value not credited");
        assertNoRevertedAccountFrame(d, acct);
        _assertOnlyPublishedWrite(d, acct, 0, KEY_BIRTH_LIT);
        assertEq(logs.length, 1, "account logs of the batch");
        assertConfigured(logs[0], acct, h);
    }

    function _batchDuplicate(address acct, bytes memory data) private {
        assertEq(publishedOf(acct), KEY_BIRTH_LIT, "setup: the state is not published");
        uint256[5] memory before = snap5(acct);
        vm.recordLogs();
        rejectExact(acct, ENTRYPOINT, 0, data, errDuplicate());
        rejectExact(acct, ENTRYPOINT, PUB_VALUE, data, errDuplicate());
        assertEq(vm.getRecordedLogs().length, 0, "a rejected batch logged");
        assertSnap5(acct, before);
    }

    /// @dev Exactly one committed storage write on the account: PUBLISHED_SLOT, from `old` to `key`.
    function _assertOnlyPublishedWrite(VmSafe.AccountAccess[] memory d, address acct, uint256 old, uint256 key)
        private
        pure
    {
        uint256 n;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.StorageAccess[] memory s = d[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (s[k].account != acct || !s[k].isWrite || s[k].reverted) continue;
                n++;
                assertEq(s[k].slot, bytes32(PUBLISHED_SLOT), "committed write outside PUBLISHED_SLOT");
                assertEq(uint256(s[k].previousValue), old, "PUBLISHED_SLOT: previous value");
                assertEq(uint256(s[k].newValue), key, "PUBLISHED_SLOT: new value");
            }
        }
        assertEq(n, 1, "committed writes on the account");
    }
}
