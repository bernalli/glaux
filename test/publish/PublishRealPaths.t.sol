// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ECall, EHashOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {Acct, SpendOp, CurveRef, CurveOps} from "../spend/CurveFixture.sol";
import {
    PublishPathKit,
    PublishStateRecorder,
    PublishRevertTarget,
    PubBlock,
    PubChain,
    BlockReq
} from "./PublishPathKit.sol";

/// @notice publishConfig nested in the calls of real operations (LIJ-02): a native spend with LOCK on (spec §7.1,
/// §7.9 LOCK), a SEL_UPDATE_SPEND bundle whose calls see the final state and root (spec §7.4), and an execute4337
/// batch (spec §7.2). Every account is born through a real initialize; every later state comes from real blocks,
/// spends and publications, never from vm.store.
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

    /// @notice LIJ-02, spec §7.1 and §7.9 LOCK: a real spend from the birth state whose calls are [a recorder that
    /// reads state(), a CALL of the account to itself with SEL_PUBLISH || current HashOpening], with inner value 0
    /// and > 0. The spend applies, the recorder saw LOCK on, STATE_SLOT = st + 1, PUBLISHED_SLOT = the birth key, the
    /// committed writes are STATE_SLOT twice and PUBLISHED_SLOT once, the logs are Configured then Executed. A later
    /// publication from a third party is Duplicate.
    function test_PUBLISH_insideRealSpend_lockOn_publishesOnce() public {
        Acct memory a = bornReal(3, [uint8(3), 4, 1, 0], 0xB101);
        uint256 snap = vm.snapshotState();
        _lockedPublish(a, 0);
        assertTrue(vm.revertToState(snap), "snapshot not restored");
        _lockedPublish(a, PUB_VALUE);
    }

    function _lockedPublish(Acct memory a, uint256 innerValue) private {
        EHashOpening memory h = openingOf(a);
        uint256 st = stateOf(a.addr);
        assertEq(st, birthWord(a.c), "setup: not the birth state");
        assertEq(publishedOf(a.addr), 0, "setup: already published");
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(address(recorder), 0, CALL_GAS, abi.encodeCall(PublishStateRecorder.observe, ()));
        cs[1] = ECall(a.addr, innerValue, CALL_GAS, publishData(h));
        SpendOp memory sp = spendOn(a, cs, nonceAt(a.addr));
        uint256[5] memory expected = snap5(a.addr);
        expected[0] = CurveRef.stateAfterSpend(st);
        expected[4] = KEY_BIRTH_LIT;
        uint256 balance = a.addr.balance;

        vm.recordLogs();
        startDiff();
        callOkValue(a.addr, 0, CurveOps.encodeSpend(sp));
        VmSafe.AccountAccess[] memory d = stopDiff();
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), a.addr);

        assertEq(recorder.calls(), 1, "recorder not called once");
        assertTrue(recorder.seen() & LOCK != 0, "LOCK was off during the calls of the spend");
        assertEq(recorder.seen(), (st + 1) | LOCK, "state word seen during the calls");
        assertSnap5(a.addr, expected);
        assertEq(a.addr.balance, balance, "the call of the account to itself changed its balance");
        assertNoRevertedAccountFrame(d, a.addr);
        _assertLockedSpendWrites(d, a.addr, st);
        _assertSelfPublishCalls(d, a.addr, cs[1].data, innerValue, false, 1);
        assertEq(logs.length, 2, "account logs of the spend");
        assertConfigured(logs[0], a.addr, h);
        assertExecuted(logs[1], a.addr, sp.digest);

        publishDirectRejects(a.addr, h, CALLER, errDuplicate());
    }

    /// @dev Committed writes on the account: STATE_SLOT (st -> (st + 1) | LOCK, then -> st + 1, in this order) and
    /// PUBLISHED_SLOT once (0 -> the birth key). Nothing else.
    function _assertLockedSpendWrites(VmSafe.AccountAccess[] memory d, address acct, uint256 st) private pure {
        uint256[2] memory prevs;
        uint256[2] memory news;
        uint256 states;
        uint256 published;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.StorageAccess[] memory s = d[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (s[k].account != acct || !s[k].isWrite || s[k].reverted) continue;
                if (s[k].slot == bytes32(STATE_SLOT)) {
                    assertLt(states, 2, "more than two committed writes of STATE_SLOT");
                    prevs[states] = uint256(s[k].previousValue);
                    news[states] = uint256(s[k].newValue);
                    states++;
                } else {
                    assertEq(s[k].slot, bytes32(PUBLISHED_SLOT), "committed write outside STATE_SLOT, PUBLISHED_SLOT");
                    assertEq(uint256(s[k].previousValue), 0, "PUBLISHED_SLOT: previous value");
                    assertEq(uint256(s[k].newValue), KEY_BIRTH_LIT, "PUBLISHED_SLOT: new value");
                    published++;
                }
            }
        }
        assertEq(states, 2, "committed writes of STATE_SLOT");
        assertEq(published, 1, "committed writes of PUBLISHED_SLOT");
        assertEq(prevs[0], st, "first STATE_SLOT write: previous value");
        assertEq(news[0], (st + 1) | LOCK, "first STATE_SLOT write: (st + 1) | LOCK");
        assertEq(prevs[1], (st + 1) | LOCK, "second STATE_SLOT write: previous value");
        assertEq(news[1], st + 1, "second STATE_SLOT write: st + 1");
    }

    // ================================================================== Duplicate bubbles out of a native spend

    /// @notice Spec §7.1 and §7.9 step 4: on a published state, a real spend whose only call publishes the current
    /// opening reverts with exactly the 4-byte Duplicate; nothing changes and nothing is logged. The same spend
    /// without that call applies. Once at the birth state (n = 3), once after a real REPLACE (n = 4).
    function test_PUBLISH_4_duplicateInsideRealSpend_bubblesAndUndoesTheSpend() public {
        Acct memory a = bornReal(3, [uint8(4), 3, 2, 0], 0xB201);
        publishDirectOk(a.addr, openingOf(a), CALLER, 0, KEY_BIRTH_LIT);
        _duplicateInSpend(a);

        Acct memory b = bornReal(4, [uint8(3), 4, 1, 2], 0xB202);
        PubChain memory c = buildChain(b, 0, reqs1(reqReplace(2, 3)), keccak256("glaux.test.publish.duplicate"));
        applyConfig(b.addr, c.blocks[0], c.models[1]);
        publishDirectOk(b.addr, openingOf(c.models[1]), address(this), PUB_VALUE, KEY_U1_E0_LIT);
        _duplicateInSpend(c.models[1]);
    }

    function _duplicateInSpend(Acct memory a) private {
        bytes memory publication = publishData(openingOf(a));
        uint64 nonce = nonceAt(a.addr);
        bytes memory data = CurveOps.encodeSpend(spendOn(a, CurveOps.oneCall(a.addr, 0, publication), nonce));
        uint256[5] memory before = snap5(a.addr);
        vm.recordLogs();
        startDiff();
        rejectExact(a.addr, address(this), 0, data, errDuplicate());
        rejectExact(a.addr, CALLER, PUB_VALUE, data, errDuplicate());
        VmSafe.AccountAccess[] memory d = stopDiff();
        assertEq(vm.getRecordedLogs().length, 0, "a rejected spend logged");
        assertSnap5(a.addr, before);
        assertEq(nonceAt(a.addr), nonce, "nonce moved");
        assertNoWrites(d, a.addr);
        _assertSelfPublishCalls(d, a.addr, publication, 0, true, 2);
        (uint256 tried,) = publishedWrites(d, a.addr);
        assertEq(tried, 0, "a Duplicate publication tried to write PUBLISHED_SLOT");

        SpendOp memory control = spendOn(a, CurveOps.noCalls(), nonce);
        vm.recordLogs();
        applySpend(a.addr, control);
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), a.addr);
        assertEq(logs.length, 1, "control: account logs");
        assertExecuted(logs[0], a.addr, control.digest);
    }

    // ============================================================== a later call reverts: the marker rolls back

    /// @notice LIJ-02, spec §5.5 and §7.1: a real spend with calls [publish(current), a call that reverts with R]
    /// reverts with exactly R; the publication write is rolled back with the spend: five slots unchanged, no committed
    /// log. Then a direct publication of the same opening succeeds (the pair is still unpublished) and a second one
    /// is Duplicate. PUBLISHED_SLOT starts at 0 (birth state) and at the key of an earlier state (after a publication
    /// and a real REPLACE).
    function test_PUBLISH_insideRealSpend_laterCallReverts_markerRolledBack() public {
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
        bytes memory data = CurveOps.encodeSpend(spendOn(a, cs, nonceAt(a.addr)));
        uint256[5] memory before = snap5(a.addr);
        _rolledBackOnce(a.addr, h, data, 0);
        _rolledBackOnce(a.addr, h, data, PUB_VALUE);
        assertSnap5(a.addr, before);
        publishDirectOk(a.addr, h, CALLER, PUB_VALUE, currentKey);
        before[4] = currentKey;
        vm.recordLogs();
        rejectExact(a.addr, address(this), 0, data, errDuplicate());
        assertEq(vm.getRecordedLogs().length, 0, "a spend with a duplicate publication logged");
        assertSnap5(a.addr, before);
        publishDirectRejects(a.addr, h, address(this), errDuplicate());
    }

    function _rolledBackOnce(address acct, EHashOpening memory h, bytes memory data, uint256 value) private {
        uint256 balance = acct.balance;
        uint256 own = address(this).balance;
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        _assertMarkerRolledBack(stopDiff(), acct);
        assertFalse(ok, "the spend applied although a later call reverted");
        assertEq(ret, REVERT_REASON, "revert data of the failing call not propagated unchanged");
        // The only account log is the Configured of the nested publication, inside the reverted frame.
        Vm.Log[] memory logs = logsFrom(vm.getRecordedLogs(), acct);
        assertEq(logs.length, 1, "expected the rolled-back Configured log");
        assertConfigured(logs[0], acct, h);
        assertEq(acct.balance, balance, "account balance changed by a rejected spend");
        assertEq(address(this).balance, own, "presenter balance changed by a rejected spend");
    }

    /// @dev The call into the account reverted; the nested publication wrote PUBLISHED_SLOT once and the write was
    /// rolled back; no write on the account survived.
    function _assertMarkerRolledBack(VmSafe.AccountAccess[] memory d, address acct) private view {
        assertTopFrameReverted(d, acct);
        (uint256 tried, uint256 kept) = publishedWrites(d, acct);
        assertEq(tried, 1, "the publication inside the spend did not write PUBLISHED_SLOT");
        assertEq(kept, 0, "the publication write survived the revert");
        assertNoWrites(d, acct);
    }

    // ============================================================ publication inside a SEL_UPDATE_SPEND bundle

    /// @notice LIJ-02 and S-29, spec §7.4: inside a real bundle the calls see the final state and root, so only the
    /// final opening passes step 3. Bundles from the birth state: k = 1 (REPLACE), k = 2 (REPLACE, INIT_RESERVE
    /// 0 -> 1), k = 2 (INIT_RESERVE 0 -> 1, INIT_RESERVE 1 -> 2). With the call publish(final opening) the bundle
    /// applies, PUBLISHED_SLOT is the key literal, the logs are the block events, Configured, Executed. With the call
    /// publish(opening before the bundle), and for k = 2 publish(opening after block 1), the bundle is BadConfig.
    function test_UPDSPEND_publishInsideCalls_onlyTheFinalOpeningPasses() public {
        _bundleCase(reqs1(reqReplace(2, 3)), 0xB401, KEY_U1_E0_LIT);
        _bundleCase(reqs2(reqReplace(2, 4), reqReserve()), 0xB402, KEY_U2_E1_LIT);
        _bundleCase(reqs2(reqReserve(), reqReserve()), 0xB403, KEY_U2_E2_LIT);
    }

    function _bundleCase(BlockReq[] memory reqs, uint256 seed, uint256 keyLit) private {
        Acct memory a = bornReal(3, [uint8(3), 4, 1, 0], seed);
        PubChain memory c = buildChain(a, 0, reqs, keccak256(abi.encode("glaux.test.publish.bundle", seed)));
        Acct memory fin = c.models[reqs.length];
        assertEq(pairKey(uint16(reqs.length), fin.pqEpoch), keyLit, "fixture: key literal of the final state");
        uint256 snap = vm.snapshotState();
        _bundleFinalOpening(a.addr, c, keyLit);
        assertTrue(vm.revertToState(snap), "snapshot not restored");
        _bundleStaleOpening(a.addr, c, openingOf(c.models[0]));
        if (reqs.length == 2) _bundleStaleOpening(a.addr, c, openingOf(c.models[1]));
        assertEq(publishedOf(a.addr), 0, "a rejected bundle left PUBLISHED_SLOT written");
    }

    function _bundleFinalOpening(address acct, PubChain memory c, uint256 key) private {
        Acct memory fin = c.models[c.models.length - 1];
        EHashOpening memory h = openingOf(fin);
        SpendOp memory sp = spendOn(fin, CurveOps.oneCall(acct, 0, publishData(h)), nonceAt(acct));
        uint256[5] memory expected = snap5(acct);
        expected[0] = CurveRef.stateAfterSpend(stateAfterBlocks(expected[0], c.blocks));
        expected[1] = uint256(fin.pqRoot);
        expected[4] = key;

        vm.recordLogs();
        startDiff();
        callOkValue(acct, 0, bundleData(c.blocks, sp));
        VmSafe.AccountAccess[] memory d = stopDiff();

        assertSnap5(acct, expected);
        assertNoRevertedAccountFrame(d, acct);
        (uint256 tried, uint256 kept) = publishedWrites(d, acct);
        assertEq(tried, 1, "writes of PUBLISHED_SLOT");
        assertEq(kept, 1, "committed writes of PUBLISHED_SLOT");
        _assertBundleLogs(logsFrom(vm.getRecordedLogs(), acct), acct, c.blocks, h, sp.digest);
    }

    /// @dev The events of every block in order, then Configured(final opening), then Executed(d).
    function _assertBundleLogs(
        Vm.Log[] memory logs,
        address acct,
        PubBlock[] memory blocks,
        EHashOpening memory h,
        bytes32 d
    ) private pure {
        uint256 count = 2;
        for (uint256 b = 0; b < blocks.length; b++) {
            bool emitsDiscover = !blocks[b].reserve && (blocks[b].op == 1 || blocks[b].op == 2);
            count += (blocks[b].reserve || emitsDiscover) ? 2 : 1;
        }
        assertEq(logs.length, count, "account logs of the bundle");
        uint256 at;
        for (uint256 b = 0; b < blocks.length; b++) {
            at = assertBlockLogs(logs, at, acct, blocks[b]);
        }
        assertConfigured(logs[at], acct, h);
        assertExecuted(logs[at + 1], acct, d);
    }

    function _bundleStaleOpening(address acct, PubChain memory c, EHashOpening memory stale) private {
        Acct memory fin = c.models[c.models.length - 1];
        bytes memory publication = publishData(stale);
        SpendOp memory sp = spendOn(fin, CurveOps.oneCall(acct, 0, publication), nonceAt(acct));
        bytes memory data = bundleData(c.blocks, sp);
        uint256[5] memory before = snap5(acct);
        _staleOnce(acct, data, 0, sp.digest, publication);
        _staleOnce(acct, data, PUB_VALUE, sp.digest, publication);
        assertSnap5(acct, before);
    }

    function _staleOnce(address acct, bytes memory data, uint256 value, bytes32 d, bytes memory publication) private {
        uint256 balance = acct.balance;
        uint256 own = address(this).balance;
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        VmSafe.AccountAccess[] memory diff = stopDiff();
        _assertStaleDiff(diff, acct);
        _assertSelfPublishCalls(diff, acct, publication, 0, true, 1);
        assertFalse(ok, "a bundle publishing a stale opening applied");
        assertEq(ret, errBadConfig(), "revert data of the stale publication");
        _assertOnlyBlockEvents(logsFrom(vm.getRecordedLogs(), acct), d);
        assertEq(acct.balance, balance, "account balance changed by a rejected bundle");
        assertEq(address(this).balance, own, "presenter balance changed by a rejected bundle");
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

    /// @dev The call into the account reverted, no write of PUBLISHED_SLOT was even tried (step 3 fails before step
    /// 4), no write on the account survived.
    function _assertStaleDiff(VmSafe.AccountAccess[] memory d, address acct) private view {
        assertTopFrameReverted(d, acct);
        (uint256 tried,) = publishedWrites(d, acct);
        assertEq(tried, 0, "a BadConfig publication tried to write PUBLISHED_SLOT");
        assertNoWrites(d, acct);
    }

    /// @dev Only block events, recorded inside the reverted frame: no Configured, no Executed.
    function _assertOnlyBlockEvents(Vm.Log[] memory logs, bytes32 d) private pure {
        for (uint256 i = 0; i < logs.length; i++) {
            bytes32 t = logs[i].topics.length > 0 ? logs[i].topics[0] : bytes32(0);
            assertTrue(
                t == KEY_CHANGED_TOPIC || t == PQ_CHANGED_TOPIC || t == keccak256("Discover(bytes32)"),
                "a log other than a block event"
            );
            assertTrue(t != d, "Executed logged by a rejected bundle");
        }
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
