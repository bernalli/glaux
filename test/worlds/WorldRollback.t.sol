// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldChild, WorldBatchTarget} from "./WorldTargets.sol";
import {WorldQualificationBase, IWorldErc20} from "./WorldQualificationBase.sol";

/// @notice Qualification of full call rollback in the world tool: an aggregate call whose last call reverts leaves
/// the target, the token, the allowance, the balances, the creations and the committed events exactly as before;
/// failed attempts are journaled and replayed; the other world never sees any of it.
/// @dev The aggregate caller is the test target WorldBatchTarget: it plays the account whose allowance and balance
/// the aggregate changes. Every top-level action raises the origin's EVM nonce by one, whatever its outcome (the
/// runner emulates the transaction nonce), so a rolled-back action still differs from the base by that nonce.
contract WorldRollbackTest is WorldQualificationBase {
    uint256 internal constant POS_NEW = type(uint256).max;

    uint256 internal constant A_ALLOWANCE = 333;
    uint256 internal constant A_VALUE = 0.4 ether;
    uint256 internal constant B_ALLOWANCE = 444;
    uint256 internal constant B_VALUE = 0.6 ether;
    uint256 internal constant DEPOSIT = 1.5 ether;

    /// @notice On A the aggregate approves, sends ETH, CREATE2s a child, emits an event and then calls the reverter:
    /// the outcome is the reverter's data and everything equals the pre-state. B is untouched, then commits the same
    /// aggregate without the reverting call; switching A→B→A and B→A→B never brings the rolled-back effects back.
    function test_worlds_full_call_rollback() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();

        WorldBatchTarget.Call[] memory calls = new WorldBatchTarget.Call[](3);
        calls[0] = WorldBatchTarget.Call(TOKEN, 0, abi.encodeCall(IWorldErc20.approve, (SPENDER, A_ALLOWANCE)));
        calls[1] = WorldBatchTarget.Call(RECIPIENT, A_VALUE, "");
        calls[2] = WorldBatchTarget.Call(REVERTER, 0, "");
        WorldActionRunner.Action memory a =
            _call(0, BATCH, 0, abi.encodeCall(WorldBatchTarget.execute, (CHILD_SALT, calls)));
        _expect(a, false, _revertData(), _noLogs());
        WorldStateReader.Projection memory postA = _at(base, 0);
        _addNonce(postA, d, ACCOUNT, 1);
        _expectPost(a, postA);

        WorldActionRunner.Outcome memory o = _applyOk(s, 0, a);
        assertFalse(o.success, "aggregate reverted");
        assertEq(o.returndata, _revertData(), "reverter data bubbled verbatim");
        assertEq(o.events.length, 0, "no committed event");
        assertEq(s.journals[0].length, 1, "the failed attempt is journaled");
        _assertRolledBack(d, base);

        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B untouched by A's attempt");
        WorldStateReader.Projection memory postB = _commitOnB(s, d, base);
        _assertCommittedOnB();

        // A→B→A
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), postA, "A after B committed");
        _assertRolledBack(d, base);
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), postB, "B");
        _assertCommittedOnB();
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), postA, "A again");
        _assertRolledBack(d, base);

        // B→A→B
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), postB, "B again");
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), postA, "A last");
        _assertRolledBack(d, base);
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), postB, "B last");
        _assertCommittedOnB();
    }

    /// @notice A journal holds a failed attempt and then a successful aggregate with a partial commit (a deposit
    /// kept, a reverted call tolerated). After a switch both are replayed: the deposit reappears and the origin nonce
    /// counts both attempts.
    function test_worlds_failed_attempt_journaled() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();

        WorldBatchTarget.Call[] memory calls = new WorldBatchTarget.Call[](2);
        calls[0] = WorldBatchTarget.Call(TOKEN, 0, abi.encodeCall(IWorldErc20.approve, (SPENDER, 1)));
        calls[1] = WorldBatchTarget.Call(REVERTER, 0, "");
        WorldActionRunner.Action memory a =
            _call(0, BATCH, 0, abi.encodeCall(WorldBatchTarget.execute, (bytes32(0), calls)));
        _expect(a, false, _revertData(), _noLogs());
        WorldStateReader.Projection memory post = _at(base, 0);
        _addNonce(post, d, ACCOUNT, 1);
        _expectPost(a, post);
        _applyOk(s, 0, a);

        calls[0] = WorldBatchTarget.Call(ENTRYPOINT, DEPOSIT, abi.encodeCall(IStakeManager.depositTo, (BATCH)));
        a = _call(0, BATCH, 0, abi.encodeCall(WorldBatchTarget.executeTolerant, (bytes32(0), calls)));
        _expect(
            a,
            true,
            "",
            _logs(
                _plainLog(BATCH, BATCHED_TOPIC, 2), _depositedLog(BATCH, DEPOSIT), _plainLog(BATCH, TOLERATED_TOPIC, 1)
            )
        );
        post = _at(base, 0);
        _addNonce(post, d, ACCOUNT, 2);
        _patchSlot(post, d, BATCH, bytes32(0), bytes32(uint256(1)));
        _subBalance(post, d, BATCH, DEPOSIT);
        _addBalance(post, d, ENTRYPOINT, DEPOSIT);
        _patchSlot(post, d, ENTRYPOINT, _epDepositSlot(BATCH), bytes32(DEPOSIT));
        _patchDeposit(post, d, BATCH, DEPOSIT);
        _expectPost(a, post);
        _applyOk(s, 0, a);
        assertEq(s.journals[0].length, 2, "both attempts journaled");

        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B");
        assertEq(IStakeManager(ENTRYPOINT).getDepositInfo(BATCH).deposit, 0, "B has no deposit");

        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), post, "A replayed both attempts");
        assertEq(IStakeManager(ENTRYPOINT).getDepositInfo(BATCH).deposit, DEPOSIT, "partial commit replayed");
        assertEq(vm.getNonce(ACCOUNT), base.accounts[_accountIndex(d, ACCOUNT)].nonce + 2, "origin nonce counts both");
    }

    /// @notice run step 7, reverted frame: inside an aggregate that reverts, the token writes the allowance slot of
    /// (BATCH, OTHER_SPENDER), which the domain does not declare. The write is undone by the EVM but still checked.
    /// The target's own write (slot 0) is declared, so the token write is the first violation.
    /// Mutant: skip reverted entries in the domain check.
    function test_worlds_run_step7_writeInRevertedFrame_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldBatchTarget.Call[] memory calls = new WorldBatchTarget.Call[](2);
        calls[0] = WorldBatchTarget.Call(TOKEN, 0, abi.encodeCall(IWorldErc20.approve, (OTHER_SPENDER, 1)));
        calls[1] = WorldBatchTarget.Call(REVERTER, 0, "");
        WorldActionRunner.Action memory a =
            _call(0, BATCH, 0, abi.encodeCall(WorldBatchTarget.execute, (bytes32(0), calls)));
        _expect(a, false, _revertData(), _noLogs());

        bytes32 journals = keccak256(abi.encode(s.journals));
        (, bytes memory cause) = WorldSwap.tryApplyAction(s, 0, a);
        assertEq(
            cause,
            abi.encodeWithSelector(
                WorldActionRunner.DomainViolation.selector,
                POS_NEW,
                TOKEN,
                allowanceSlotBatchOther,
                WorldActionRunner.KIND_STORAGE
            ),
            "cause"
        );
        assertEq(keccak256(abi.encode(s.journals)), journals, "journals unchanged");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice B applies the aggregate without the reverting call and commits it. Returns B's projection after it.
    function _commitOnB(
        WorldSwap.Session memory s,
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base
    ) internal returns (WorldStateReader.Projection memory post) {
        WorldBatchTarget.Call[] memory calls = new WorldBatchTarget.Call[](2);
        calls[0] = WorldBatchTarget.Call(TOKEN, 0, abi.encodeCall(IWorldErc20.approve, (SPENDER, B_ALLOWANCE)));
        calls[1] = WorldBatchTarget.Call(RECIPIENT, B_VALUE, "");
        WorldActionRunner.Action memory a =
            _call(1, BATCH, 0, abi.encodeCall(WorldBatchTarget.execute, (CHILD_SALT, calls)));
        _expect(a, true, "", _logs(_plainLog(BATCH, BATCHED_TOPIC, 2), _batchApprovalLog(B_ALLOWANCE)));

        post = _at(base, 1);
        _addNonce(post, d, ACCOUNT, 1);
        _patchSlot(post, d, BATCH, bytes32(0), bytes32(uint256(1)));
        _addNonce(post, d, BATCH, 1);
        _subBalance(post, d, BATCH, B_VALUE);
        _addBalance(post, d, RECIPIENT, B_VALUE);
        _patchSlot(post, d, TOKEN, allowanceSlotBatchSpender, bytes32(B_ALLOWANCE));
        _patchAllowance(post, d, BATCH, SPENDER, B_ALLOWANCE);
        _patchCode(post, d, _batchChild(), type(WorldChild).runtimeCode);
        _patchNonce(post, d, _batchChild(), 1);
        _expectPost(a, post);
        _applyOk(s, 1, a);
    }

    function _batchApprovalLog(uint256 amount) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](3);
        t[0] = APPROVAL_TOPIC;
        t[1] = bytes32(uint256(uint160(BATCH)));
        t[2] = bytes32(uint256(uint160(SPENDER)));
        return VmSafe.Log(t, abi.encode(amount), TOKEN);
    }

    /// @notice A's rolled-back effects are absent, read directly from the EVM.
    function _assertRolledBack(WorldStateReader.Domain memory d, WorldStateReader.Projection memory base)
        internal
        view
    {
        assertEq(block.chainid, CHAIN_A, "chain id A");
        assertEq(uint256(vm.load(BATCH, bytes32(0))), 0, "target storage");
        assertEq(vm.getNonce(BATCH), base.accounts[_accountIndex(d, BATCH)].nonce, "target nonce");
        assertEq(BATCH.balance, BATCH_FUNDS, "target balance");
        assertEq(RECIPIENT.balance, RECIPIENT_FUNDS, "recipient balance");
        assertEq(IWorldErc20(TOKEN).allowance(BATCH, SPENDER), 0, "allowance");
        assertEq(_batchChild().code.length, 0, "child creation");
    }

    /// @notice B's committed effects are present, read directly from the EVM.
    function _assertCommittedOnB() internal view {
        assertEq(block.chainid, CHAIN_B, "chain id B");
        assertEq(uint256(vm.load(BATCH, bytes32(0))), 1, "target storage");
        assertEq(BATCH.balance, BATCH_FUNDS - B_VALUE, "target balance");
        assertEq(RECIPIENT.balance, RECIPIENT_FUNDS + B_VALUE, "recipient balance");
        assertEq(IWorldErc20(TOKEN).allowance(BATCH, SPENDER), B_ALLOWANCE, "allowance");
        assertEq(_batchChild().code, type(WorldChild).runtimeCode, "child creation");
    }
}
