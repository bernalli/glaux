// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {Acct, CurveFixture, CurveOps, CurveRef} from "../spend/CurveFixture.sol";
import "../../src/lib/GlauxConstants.sol" as G;

contract GlauxPqSpendTest is CurveFixture {
    bytes4 private constant CHECK_PQ_SPEND = 0xf54f2be0;

    address private constant TARGET = address(0xB0B);

    struct Spend {
        address account;
        uint256 state;
        bytes32 root;
        bytes32 digest;
        bytes body;
    }

    /// @dev Stub the two signature verdicts for these exact inputs. The checks contract computes the digest itself.
    function _prepare(address account) private returns (Spend memory s) {
        s.account = account;
        s.state = G.ANCHORED | G.MODE_PQ | 73;
        EPqOpening memory opening;
        opening.pqEpoch = 5;
        EPqSig memory a = EPqSig(0, bytes32(uint256(31)), new bytes(G.SLH_SIG_LEN));
        EPqSig memory b = EPqSig(2, bytes32(uint256(47)), new bytes(G.SLH_SIG_LEN));
        opening.keyIds[a.index] = keccak256(abi.encodePacked(a.pk));
        opening.keyIds[b.index] = keccak256(abi.encodePacked(b.pk));
        s.root = GlauxRef.pqRoot(opening.pqEpoch, opening.keyIds);
        vm.store(account, bytes32(G.STATE_SLOT), bytes32(s.state));
        vm.store(account, bytes32(G.PQ_ROOT_SLOT), s.root);
        ECall[] memory calls = CurveOps.oneCall(TARGET, 1, hex"87654321");
        vm.deal(account, 1 ether);
        s.digest = GlauxRef.wrap(
            account,
            keccak256(
                abi.encode(
                    keccak256(
                        "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
                    ),
                    s.root,
                    block.chainid,
                    uint64(73),
                    DEFAULT_VALID_UNTIL,
                    GlauxRef.callsHash(calls)
                )
            )
        );
        s.body = bytes.concat(
            abi.encodePacked(DEFAULT_VALID_UNTIL),
            GlauxEncoder.pqOpening(opening),
            GlauxEncoder.pqPair(a, b),
            GlauxEncoder.calls(calls)
        );
        _stubValidProof(a, s.digest);
        _stubValidProof(b, s.digest);
    }

    function _stubValidProof(EPqSig memory proof, bytes32 d) private {
        bytes memory input = abi.encodeCall(
            GlauxSlhVerifier.verifyPure, (abi.encodePacked(proof.pk), "", abi.encodePacked(d), proof.sig)
        );
        vm.mockCall(SLH_VERIFIER, input, abi.encode(uint256(1)));
    }

    function test_checksExactEndBeforeExpiryAndExpiryBeforeRoot() public view {
        bytes memory body = new bytes(15916);
        (bool ok, bytes memory reason) = CHECKS.staticcall(
            abi.encodeWithSelector(CHECK_PQ_SPEND, 0, bytes32(0), bytes32(0), bytes.concat(body, hex"00"))
        );
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadEncoding.selector));
        (ok, reason) = CHECKS.staticcall(abi.encodeWithSelector(CHECK_PQ_SPEND, 0, bytes32(0), bytes32(0), body));
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.Expired.selector));
    }

    function test_pqSpendGuardPrecedesGrammar() public {
        Acct memory account = _account3("pq.spend", 3, 3, 1);
        bytes memory data = abi.encodePacked(G.SEL_PQ_SPEND);
        (bool ok, bytes memory reason) = account.addr.call(data);
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadState.selector));
        vm.store(account.addr, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ));
        (ok, reason) = account.addr.call(data);
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadEncoding.selector));
    }

    /// @dev Both deliveries use the same clone, state, calldata and frame. Only the checks reply changes.
    function test_changedDigestRejectsBeforeAnyWriteOrCall() public {
        Spend memory s = _prepare(_account3("custody", 3, 3, 1).addr);
        bytes memory realChecks = CHECKS.code;
        bytes memory data = abi.encodePacked(G.SEL_PQ_SPEND, s.body);
        vm.etch(CHECKS, abi.encodePacked(hex"7f", bytes32(uint256(s.digest) ^ 1), hex"5f5260205ff3"));
        vm.record();
        vm.startStateDiffRecording();
        (bool ok, bytes memory reason) = s.account.call(data);
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        (, bytes32[] memory writes) = vm.accesses(s.account);
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadState.selector));
        assertEq(writes.length, 0);
        _assertOrder(s, diff, 1);
        assertEq(_visits(diff, TARGET), 0);
        assertEq(_state(s.account), s.state);

        vm.etch(CHECKS, realChecks);
        vm.record();
        vm.recordLogs();
        vm.startStateDiffRecording();
        (ok, reason) = s.account.call(data);
        diff = vm.stopAndReturnStateDiff();
        (, writes) = vm.accesses(s.account);
        assertTrue(ok);
        assertEq(reason.length, 0);
        assertEq(writes.length, 2);
        assertEq(writes[0], bytes32(G.STATE_SLOT));
        assertEq(writes[1], bytes32(G.STATE_SLOT));
        // One signed Call. Its value goes to an account with no balance and no code, so the call guard first reads
        // the balance and the code size of TARGET to select the new-account overhead: two probes, no other access.
        assertEq(_kindVisits(diff, TARGET, VmSafe.AccountAccessKind.Call), 1);
        assertEq(_kindVisits(diff, TARGET, VmSafe.AccountAccessKind.Balance), 1);
        assertEq(_kindVisits(diff, TARGET, VmSafe.AccountAccessKind.Extcodesize), 1);
        assertEq(_visits(diff, TARGET), 3);
        _assertOrder(s, diff, 4);
        assertEq(_state(s.account), s.state + 1);
        assertEq(TARGET.balance, 1);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, s.account);
        _assertExecutedLog(logs[0], s.digest);
    }

    /// @dev In the implementation frame, the only external operations are the bridge and the signed Call, the latter
    /// preceded by the balance and code-size probes of its target, after the LOCK write. The frame resumes after
    /// each call and writes the corresponding state word in that order.
    function _assertOrder(Spend memory s, VmSafe.AccountAccess[] memory diff, uint256 expectedStage) private pure {
        uint256 stage;
        bool readState;
        bool readRoot;
        for (uint256 i; i < diff.length; ++i) {
            VmSafe.AccountAccess memory f = diff[i];
            if (f.accessor == s.account && f.kind != VmSafe.AccountAccessKind.Resume) {
                if (f.account == IMPL) {
                    assertEq(i, 1);
                    assertEq(uint8(f.kind), uint8(VmSafe.AccountAccessKind.DelegateCall));
                } else if (f.account == CHECKS) {
                    assertTrue(stage == 0 && readState && readRoot);
                    assertEq(uint8(f.kind), uint8(VmSafe.AccountAccessKind.StaticCall));
                    assertEq(f.data, abi.encodeWithSelector(CHECK_PQ_SPEND, s.state, s.root, bytes32(0), s.body));
                    stage = 1;
                } else {
                    assertEq(f.account, TARGET);
                    assertEq(stage, 2);
                    if (f.kind == VmSafe.AccountAccessKind.Call) {
                        stage = 3;
                    } else {
                        assertTrue(
                            f.kind == VmSafe.AccountAccessKind.Balance || f.kind == VmSafe.AccountAccessKind.Extcodesize
                        );
                    }
                }
            }
            for (uint256 j; j < f.storageAccesses.length; ++j) {
                VmSafe.StorageAccess memory op = f.storageAccesses[j];
                if (op.account != s.account) continue;
                if (op.isWrite) {
                    assertEq(op.slot, bytes32(G.STATE_SLOT));
                    assertTrue(stage == 1 || stage == 3);
                    assertEq(uint256(op.newValue), stage == 1 ? (s.state + 1) | G.LOCK : s.state + 1);
                    ++stage;
                } else if (stage == 0) {
                    if (op.slot == bytes32(G.STATE_SLOT)) readState = true;
                    if (op.slot == bytes32(G.PQ_ROOT_SLOT)) readRoot = true;
                }
            }
        }
        assertEq(stage, expectedStage);
    }

    /// @dev Every access to `target` of any kind but Resume: calls, and balance or code probes. Zero means that
    /// `target` was not touched at all.
    function _visits(VmSafe.AccountAccess[] memory diff, address target) private pure returns (uint256 count) {
        for (uint256 i; i < diff.length; ++i) {
            if (diff[i].account == target && diff[i].kind != VmSafe.AccountAccessKind.Resume) ++count;
        }
    }

    /// @dev Accesses to `target` of exactly `kind`.
    function _kindVisits(VmSafe.AccountAccess[] memory diff, address target, VmSafe.AccountAccessKind kind)
        private
        pure
        returns (uint256 count)
    {
        for (uint256 i; i < diff.length; ++i) {
            if (diff[i].account == target && diff[i].kind == kind) ++count;
        }
    }

    function test_signedCallGasAndExactExternalRevert() public {
        Spend memory s = _prepare(_account3("call.gas", 3, 3, 1).addr);
        bytes memory data = abi.encodePacked(G.SEL_PQ_SPEND, s.body);
        vm.etch(TARGET, hex"64deadbeef015f526005601bfd");
        (bool ok, bytes memory reason) = s.account.call{gas: 500_000}(data);
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadState.selector));
        (ok, reason) = s.account.call(data);
        assertFalse(ok);
        assertEq(reason, hex"deadbeef01");
        assertEq(_state(s.account), s.state);
        assertEq(TARGET.balance, 0);
    }

    function test_coldDelegateRejectsAnAuthorizedPqSpend() public {
        Spend memory s = _prepare(_account3("cold", 3, 3, 1).addr);
        bytes memory data = abi.encodePacked(G.SEL_PQ_SPEND, s.body);
        vm.etch(s.account, CurveRef.cloneRuntime(COLD));
        (bool ok, bytes memory reason) = s.account.call(data);
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(G.BadState.selector));
        vm.etch(s.account, CurveRef.cloneRuntime(IMPL));
        (ok,) = s.account.call(data);
        assertTrue(ok);
    }

    function test_curveSpendNeitherReadsChecksNorAccessesEitherRuntime() public {
        Acct memory account = _account3("curve.spend", 3, 3, 1);
        // Same clone, signers and execution path. A signed call to either real runtime is
        // observable even though that runtime rejects the four bytes.
        for (uint256 i; i < 2; ++i) {
            address target = i == 0 ? CHECKS : COLD;
            (bool ok, VmSafe.AccountAccess[] memory diff) = _recordCurveSpend(account, target);
            assertFalse(ok);
            assertEq(_visits(diff, target), 1);
        }
        // Make every PUSH32 of CHECKS observable even if its value is subsequently discarded.
        bytes memory original = IMPL.code;
        vm.etch(IMPL, _trapChecksRead(bytes.concat(original)));
        (bool spent, VmSafe.AccountAccess[] memory accesses) = _recordCurveSpend(account, TARGET);
        assertTrue(spent);
        assertEq(_visits(accesses, CHECKS), 0);
        assertEq(_visits(accesses, COLD), 0);
        assertEq(_visits(accesses, TARGET), 1);

        Spend memory s = _prepare(account.addr);
        bytes memory data = abi.encodePacked(G.SEL_PQ_SPEND, s.body);
        (bool okPq, bytes memory reason) = account.addr.call(data);
        assertFalse(okPq);
        assertEq(reason.length, 0, "checks read trap");
        vm.etch(IMPL, original);
        (okPq,) = account.addr.call(data);
        assertTrue(okPq);
    }

    function _recordCurveSpend(Acct memory account, address target)
        private
        returns (bool ok, VmSafe.AccountAccess[] memory accesses)
    {
        bytes memory data = _spendCalldata(_spendOp(account, 0, 1, CurveOps.oneCall(target, 0, hex"87654321")));
        vm.startStateDiffRecording();
        (ok,) = account.addr.call(data);
        accesses = vm.stopAndReturnStateDiff();
    }

    function _trapChecksRead(bytes memory code) private pure returns (bytes memory) {
        uint256 sites;
        for (uint256 pc; pc < code.length; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op < 0x60 || op > 0x7f) continue;
            if (op == 0x7f && CurveOps.wordAt(code, pc + 1) == bytes32(uint256(uint160(CHECKS)))) {
                // PUSH0 PUSH0 REVERT in place of the address load.
                code[pc] = 0x5f;
                code[pc + 1] = 0x5f;
                code[pc + 2] = 0xfd;
                ++sites;
            }
            pc += op - 0x5f;
        }
        // v0.6.0: GlauxAccount has four PUSH32 sites of the CHECKS immutable.
        assertEq(sites, 4, "all checks address loads trapped");
        return code;
    }

    function test_rootAndNoncePrecedePairAuthentication() public {
        Spend memory s = _prepare(_account3("precedence", 3, 3, 1).addr);
        // Repeated indices are grammatical and fail authentication (spec §7.8).
        s.body[5 + 132 + 7889] = 0;
        _checkError(type(uint40).max, bytes32(0), s.body, G.BadConfig.selector);
        _checkError(type(uint40).max, s.root, s.body, G.Overflow.selector);
        _checkError(s.state, s.root, s.body, G.BadAuth.selector);
    }

    function _checkError(uint256 state, bytes32 root, bytes memory body, bytes4 expected) private view {
        (bool ok, bytes memory reason) =
            CHECKS.staticcall(abi.encodeWithSelector(CHECK_PQ_SPEND, state, root, bytes32(0), body));
        assertFalse(ok);
        assertEq(reason, abi.encodePacked(expected));
    }
}
