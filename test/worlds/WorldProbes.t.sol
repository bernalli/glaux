// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
// Imported so that the EntryPoint artifact is always built; it is installed by artifact name below.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldLogger} from "./WorldTargets.sol";

/// @notice Toolchain probes for the world tool. They do not use WorldSwap: they measure the cheatcode behaviour
/// that WorldSwap relies on and print each measured fact with console2 (`forge test -vv`).
/// @dev Documented behaviour is asserted; behaviour the cheatcode documentation leaves open is measured and printed
/// only, so each probe passes on the real toolchain whatever the answer and the printed facts decide the design.
contract WorldProbesTest is Test {
    address internal constant ACCOUNT = address(uint160(0xB001));
    address internal constant LOGGER = address(uint160(0xC005));
    address internal constant SENDER_CREATOR = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;
    address internal constant NONCANONICAL_SENDER_CREATOR = 0xc1E57FdbC97FaC8f9B080BdcCD1b82d470d7B64F;
    uint256 internal constant DEPOSIT = 0.5 ether;

    uint256 internal probeFlag;

    function setUp() public {
        vm.etch(LOGGER, type(WorldLogger).runtimeCode);
    }

    /// @notice P-ID: snapshot ids. revertToState keeps an id; revertToStateAndDelete consumes it, after which every
    /// snapshot cheatcode returns false for it; a new id differs from every earlier one. Measured only: whether
    /// consuming an earlier id also drops a later one, and whether ids grow.
    function test_probe_P_ID_snapshotIds() public {
        uint256 first = vm.snapshotState();
        uint256 second = vm.snapshotState();
        console2.log("P-ID first id", first);
        console2.log("P-ID second id", second);
        assertNotEq(first, second, "two live snapshots share an id");

        assertTrue(vm.revertToState(second), "revertToState on a live id");
        assertTrue(vm.revertToState(second), "revertToState consumed the id");

        assertTrue(vm.revertToStateAndDelete(first), "revertToStateAndDelete on a live id");
        assertFalse(vm.revertToState(first), "revertToState on a consumed id");
        assertFalse(vm.deleteStateSnapshot(first), "deleteStateSnapshot on a consumed id");
        assertFalse(vm.revertToStateAndDelete(first), "revertToStateAndDelete on a consumed id");

        bool laterKept = vm.deleteStateSnapshot(second);
        console2.log("P-ID later id alive after revertToStateAndDelete of an earlier id", laterKept);

        uint256 third = vm.snapshotState();
        console2.log("P-ID third id", third);
        assertNotEq(third, first, "consumed id reused");
        assertNotEq(third, second, "earlier id reused");
        console2.log("P-ID ids strictly increasing", first < second && second < third);
    }

    /// @notice P-ENV: which block and transaction context fields a revert to a snapshot restores. Measured only:
    /// WorldSwap sets every field explicitly after each restore whatever the answer.
    function test_probe_P_ENV_contextAfterRevert() public {
        address baseCoinbase = address(uint160(0xCB01));
        vm.chainId(11);
        vm.roll(12);
        vm.warp(13);
        vm.fee(0);
        vm.coinbase(baseCoinbase);
        vm.prevrandao(bytes32(uint256(14)));
        vm.txGasPrice(0);
        uint256 id = vm.snapshotState();

        vm.chainId(21);
        vm.roll(22);
        vm.warp(23);
        vm.fee(24);
        vm.coinbase(address(uint160(0xCB02)));
        vm.prevrandao(bytes32(uint256(25)));
        vm.txGasPrice(26);
        assertTrue(vm.revertToStateAndDelete(id), "revert to the base");

        console2.log("P-ENV chainId restored", block.chainid == 11);
        console2.log("P-ENV block.number restored", block.number == 12);
        console2.log("P-ENV timestamp restored", block.timestamp == 13);
        console2.log("P-ENV basefee restored", block.basefee == 0);
        console2.log("P-ENV coinbase restored", block.coinbase == baseCoinbase);
        console2.log("P-ENV prevrandao restored", block.prevrandao == 14);
        console2.log("P-ENV gasprice restored", tx.gasprice == 0);

        vm.fee(0);
        vm.txGasPrice(0);
    }

    /// @notice P-FAIL, clean path: a revert to a snapshot leaves no failure behind. Measured only: whether a write to
    /// the cheatcode address's storage, and a write to the test's own storage, made after the snapshot survive the
    /// revert. WorldSwap code reverts on every failure and never soft-fails, so a revert to the base cannot hide one.
    function test_probe_P_FAIL_failureFlagAcrossRevert() public {
        bytes32 slot = keccak256("glaux.probe.cheatcode-slot");
        uint256 id = vm.snapshotState();
        vm.store(address(vm), slot, bytes32(uint256(1)));
        probeFlag = 1;
        assertTrue(vm.revertToStateAndDelete(id), "revert to the base");

        console2.log("P-FAIL cheatcode-address storage survives a revert", vm.load(address(vm), slot) != 0);
        console2.log("P-FAIL test storage survives a revert", probeFlag != 0);
        vm.store(address(vm), slot, bytes32(0));
        assertFalse(failed(), "a clean path left a failure");
    }

    /// @notice P-LOGS: the log recorder keeps a log emitted in a subframe that reverted while the top call
    /// succeeded. Measured on Foundry 1.7.1: two logs are recorded, the committed one and the reverted one. The
    /// runner relies on this value (WorldActionRunner.run step 8 refuses such a call with RunnerUnsupported), so the
    /// probe asserts it: a toolchain that drops reverted logs fails here and the runner rule must be revisited.
    /// Also printed: whether the state diff marks that subframe reverted.
    function test_probe_P_LOGS_revertedSubframeLogs() public {
        vm.recordLogs();
        WorldLogger(LOGGER).emitAndSwallow();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        console2.log("P-LOGS recorded logs (1 = committed only, 2 = reverted kept)", logs.length);
        assertEq(logs.length, 2, "recorded log count: the measured recorder keeps the reverted log");
        assertEq(logs[0].emitter, LOGGER, "committed log emitter");
        assertEq(logs[0].topics[0], keccak256("Logged(uint256)"), "committed log topic");
        assertEq(logs[0].data, abi.encode(uint256(0)), "committed log data");
        assertEq(logs[1].emitter, LOGGER, "reverted log emitter");
        assertEq(logs[1].topics[0], keccak256("Logged(uint256)"), "reverted log topic");
        assertEq(logs[1].data, abi.encode(uint256(1)), "reverted log data");

        vm.startStateDiffRecording();
        WorldLogger(LOGGER).emitAndSwallow();
        Vm.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        bool marked = false;
        for (uint256 i = 0; i < diff.length; i++) {
            if (diff[i].account == LOGGER && diff[i].accessor == LOGGER && diff[i].reverted) marked = true;
        }
        console2.log("P-LOGS state diff marks the swallowed subframe reverted", marked);
    }

    /// @notice P-EPLAYOUT: EntryPoint v0.7 installed after raising its nonce to 1 puts SenderCreator at the canonical
    /// address; incrementNonce(0) and depositTo write exactly the slots that the reader formulas give. Measured
    /// only: whether a pranked call takes its value from the pranked sender, and whether it changes that sender's
    /// EVM nonce.
    function test_probe_P_EPLAYOUT_entryPointSlots() public {
        assertEq(vm.computeCreateAddress(ENTRYPOINT, 1), SENDER_CREATOR, "SenderCreator formula");
        assertEq(vm.computeCreateAddress(ENTRYPOINT, 0), NONCANONICAL_SENDER_CREATOR, "nonce-0 formula");
        vm.setNonce(ENTRYPOINT, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRYPOINT);
        assertGt(SENDER_CREATOR.code.length, 0, "SenderCreator at its canonical address");
        assertEq(NONCANONICAL_SENDER_CREATOR.code.length, 0, "nothing at the nonce-0 address");

        vm.deal(ACCOUNT, 1 ether);
        uint64 nonceBefore = vm.getNonce(ACCOUNT);
        vm.startStateDiffRecording();
        vm.prank(ACCOUNT);
        INonceManager(ENTRYPOINT).incrementNonce(0);
        vm.prank(ACCOUNT);
        IStakeManager(ENTRYPOINT).depositTo{value: DEPOSIT}(ACCOUNT);
        Vm.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();

        (bytes32[] memory slots, bytes32[] memory values) = _entryPointWrites(diff);
        assertEq(slots.length, 2, "EntryPoint write count");
        assertEq(slots[0], WorldStateReader.epNonceSlot(ACCOUNT, 0), "incrementNonce slot = reader formula");
        assertEq(slots[0], keccak256(abi.encode(uint192(0), keccak256(abi.encode(ACCOUNT, uint256(1))))), "nonce slot");
        assertEq(uint256(values[0]), 1, "incrementNonce value");
        assertEq(slots[1], WorldStateReader.epDepositSlot(ACCOUNT), "depositTo slot = reader formula");
        assertEq(slots[1], keccak256(abi.encode(ACCOUNT, uint256(0))), "deposit slot");
        assertEq(uint256(values[1]), DEPOSIT, "depositTo value");
        assertEq(INonceManager(ENTRYPOINT).getNonce(ACCOUNT, 0), 1, "getNonce");
        assertEq(IStakeManager(ENTRYPOINT).getDepositInfo(ACCOUNT).deposit, DEPOSIT, "getDepositInfo");

        console2.log(
            "P-VALUE pranked call took its value from the pranked sender", ACCOUNT.balance == 1 ether - DEPOSIT
        );
        console2.log("P-NONCE pranked call left the sender's EVM nonce unchanged", vm.getNonce(ACCOUNT) == nonceBefore);
    }

    /// @notice The committed EntryPoint storage writes of `diff`, in order.
    function _entryPointWrites(Vm.AccountAccess[] memory diff)
        internal
        pure
        returns (bytes32[] memory slots, bytes32[] memory values)
    {
        uint256 n = 0;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].account == ENTRYPOINT && sa[j].isWrite && !sa[j].reverted) n++;
            }
        }
        slots = new bytes32[](n);
        values = new bytes32[](n);
        n = 0;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].account == ENTRYPOINT && sa[j].isWrite && !sa[j].reverted) {
                    slots[n] = sa[j].slot;
                    values[n] = sa[j].newValue;
                    n++;
                }
            }
        }
    }
}
