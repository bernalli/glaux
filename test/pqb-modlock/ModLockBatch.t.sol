// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 6 real SLH verifications per test (birth 2, the MIGRA of the control batch 2, the MIGRA of the
// rejected batch 2), none in setUp.

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {HashOpen, PqbWire} from "../pq/PqbKit.sol";
import {ModLockBase, ProbeCmd, probePayload, ML_SENTINEL} from "./ModLockBase.sol";

/// @dev The functions of the EntryPoint v0.7 runtime of the test world that these tests call.
interface IEntryPointV07 {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
}

/// @notice Writes the two module slots of its caller for one module: address with moduleEpoch 1, and its code hash.
/// It stands for the module that the signed MIGRA of the vectors does not install (they install module 0). The
/// writes go through vm.store, which is part of the state of the transaction: a revert of an enclosing frame undoes
/// them (checked by test_FJ09L_fixtures_vmStoreInACallIsUndoneByTheRevert).
contract ModuleSlotWriter {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;

    address private immutable MODULE;
    bytes32 private immutable HASH;

    constructor(address module, bytes32 codeHash) {
        MODULE = module;
        HASH = codeHash;
    }

    fallback() external payable {
        VM.store(msg.sender, bytes32(MODULE_SLOT), bytes32(uint256(uint160(MODULE)) | (uint256(1) << 160)));
        VM.store(msg.sender, bytes32(MODULE_HASH_SLOT), HASH);
    }
}

/// @notice Calls the writer, then reverts when told to: the fixture check that a revert undoes the vm.store of a
/// call below it.
contract StoreThenRevert {
    function run(address writer, bool fail) external {
        (bool ok,) = writer.call("");
        require(ok, "writer");
        require(!fail, "undo");
    }
}

/// @notice L16 and L19 on the shape of L16 (spec §5.10, §7.2, S-30, T6): before MIGRA, a valid curve user operation
/// through the EntryPoint v0.7 of the test world runs execute4337 with the Calls [a call to the child; a call of the
/// account to itself with the signed MIGRA of the vector; a call to the writer of the module slots; a call of the
/// account to itself with the unknown probe selector at value 0]. The module changes one bit of the state word and
/// returns: BadState() at the return of the forward, which reverts the whole execution, MIGRA and every earlier
/// call included, back to the pre-state of the execution. Validation, the nonce of EntryPoint and the gas stay, as
/// T6 says for a failed execution caught by EntryPoint. Positive control on the same snapshot: the same batch with a
/// module that keeps the word succeeds, so execute4337 does not hold LOCK during its Calls and MIGRA by a call of
/// the account to itself is served.
/// @dev `_synthetic_`: the module slots are written by the writer (vm.store) inside the batch, after the real MIGRA.
contract ModLockBatchTest is ModLockBase {
    IEntryPointV07 internal constant EP = IEntryPointV07(ENTRYPOINT);
    address payable internal constant BENEFICIARY = payable(address(0xBEEF16));
    address internal constant BUNDLER = address(0xB0B16);

    uint256 internal constant VERIFICATION_GAS = 2_000_000;
    uint256 internal constant CALL_GAS = 120_000_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 100_000;
    uint256 internal constant FEE = 1 gwei;
    uint32 internal constant MIGRA_MIN_GAS = 40_000_000;
    uint32 internal constant CALL_MIN_GAS = 1_000_000;
    uint256 internal constant CHILD_TAG = 0x16;

    bytes32 internal constant USER_OP_EVENT_TOPIC =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 internal constant USER_OP_REVERT_TOPIC =
        keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");

    ModuleSlotWriter internal writer;

    struct Batch {
        bytes opening;
        bytes32 c;
        bytes migra;
        uint256 st;
    }

    struct Outcome {
        bool found;
        bool success;
        uint256 actualGasCost;
        bool reasonFound;
        bytes reason;
        uint256 nonceBefore;
        uint256 balanceBefore;
        uint256 beneficiaryBefore;
    }

    function _start() internal returns (Batch memory b) {
        bytes[] memory s = born(V1_SPEND);
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(s[BIRTH_STEP], 4);
        assertTrue(ok, "batch: birth opening");
        b.opening = slice(s[BIRTH_STEP], 4, h.end);
        b.c = h.c;
        b.migra = s[MIGRA_STEP];
        b.st = stateWord();
        assertEq(b.st & (MODE_PQ | LOCK | UPGRADED), 0, "batch: before MIGRA, LOCK clear");
        assertGt(ENTRYPOINT.code.length, 0, "batch: no EntryPoint in the test world");
        writer = new ModuleSlotWriter(address(probe), address(probe).codehash);
        vm.deal(acct, 10 ether);
        vm.fee(0);
    }

    /// @dev The probe command of the forward in the batch: sentinel, a call to the child, the XOR `stateXor` and a
    /// well-formed ABI word as its answer.
    function _cmd(uint256 stateXor, uint256 tag) internal view returns (ProbeCmd memory c) {
        c = cmdSentinel(tag);
        c.stateXor = stateXor;
        c.out = abi.encode(tag);
    }

    function _callData(Batch memory b, ProbeCmd memory c) internal view returns (bytes memory) {
        bytes memory calls = abi.encodePacked(
            uint8(4),
            compactCall(address(child), 0, CALL_MIN_GAS, abi.encode(CHILD_TAG)),
            compactCall(acct, 0, MIGRA_MIN_GAS, b.migra),
            compactCall(address(writer), 0, CALL_MIN_GAS, ""),
            compactCall(acct, 0, CALL_MIN_GAS, probePayload(c))
        );
        return abi.encodePacked(SEL_EXEC4337, b.c, uint16(b.st >> 40), calls);
    }

    function _requiredPrefund() internal pure returns (uint256) {
        return (VERIFICATION_GAS + CALL_GAS + PRE_VERIFICATION_GAS) * FEE;
    }

    /// @dev Builds, signs (seats 0 and 1 with the public test scalars 1 and 2) and hands one user operation to
    /// EntryPoint. Returns what EntryPoint reported and what the call left.
    function _handle(Batch memory b, ProbeCmd memory c) internal returns (Outcome memory o) {
        PackedUserOperation memory op;
        op.sender = acct;
        op.nonce = EP.getNonce(acct, 0);
        op.callData = _callData(b, c);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((FEE << 128) | FEE);
        bytes32 hash = EP.getUserOpHash(op);
        op.signature = userOpSignature(b.opening, [uint256(0), 1], [uint256(1), 2], hash, block.timestamp + 1000);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        o.nonceBefore = op.nonce;
        o.balanceBefore = acct.balance;
        o.beneficiaryBefore = BENEFICIARY.balance;
        vm.recordLogs();
        vm.prank(BUNDLER, BUNDLER);
        EP.handleOps(ops, BENEFICIARY);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != ENTRYPOINT || e.topics.length < 2 || e.topics[1] != hash) continue;
            if (e.topics[0] == USER_OP_EVENT_TOPIC) {
                o.found = true;
                (, o.success, o.actualGasCost,) = abi.decode(e.data, (uint256, bool, uint256, uint256));
            } else if (e.topics[0] == USER_OP_REVERT_TOPIC) {
                o.reasonFound = true;
                (, o.reason) = abi.decode(e.data, (uint256, bytes));
            }
        }
    }

    /// @dev Validation, the nonce of EntryPoint and the gas of T6: the account paid the prefund in validation, the
    /// nonce advanced once, the beneficiary got the actual cost and the deposit keeps the rest.
    function _assertValidationKept(Outcome memory o, string memory label) internal view {
        assertTrue(o.found, string.concat(label, ": no UserOperationEvent"));
        assertGt(o.actualGasCost, 0, string.concat(label, ": no gas paid"));
        assertEq(EP.getNonce(acct, 0), o.nonceBefore + 1, string.concat(label, ": nonce of EntryPoint"));
        assertEq(acct.balance, o.balanceBefore - _requiredPrefund(), string.concat(label, ": prefund paid"));
        assertEq(EP.balanceOf(acct), _requiredPrefund() - o.actualGasCost, string.concat(label, ": deposit left"));
        assertEq(BENEFICIARY.balance, o.beneficiaryBefore + o.actualGasCost, string.concat(label, ": beneficiary"));
    }

    /// @dev The control batch on the current snapshot: success, MIGRA kept (MODE_PQ set and nothing else in the
    /// word: execute4337 keeps the native nonce), the module slots of the writer, the forward served (sentinel and
    /// ModuleRan), the child written by the first call and by the module.
    function _control(Batch memory b) internal {
        Outcome memory o = _handle(b, _cmd(0, 0x160));
        if (o.reasonFound) assertEq(o.reason, bytes(""), "L16 control: execution reverted; reason");
        assertTrue(o.success, "L16 control: execution failed");
        _assertValidationKept(o, "L16 control");
        assertEq(stateWord(), b.st | MODE_PQ, "L16 control: state word after MIGRA in the batch");
        assertEq(
            vm.load(acct, bytes32(MODULE_SLOT)),
            bytes32(uint256(uint160(address(probe))) | (uint256(1) << 160)),
            "L16 control: MODULE_SLOT"
        );
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), address(probe).codehash, "L16 control: MODULE_HASH_SLOT");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L16 control: the forward was not served");
        assertEq(uint256(vm.load(address(child), bytes32(0))), 2, "L16 control: child calls");
    }

    /// @dev The rejected batch: execution reverted with exactly the four bytes of BadState(), the state of the
    /// execution at its pre-state (MIGRA undone: MODE_PQ clear, module slots zero; the child and
    /// the sentinel not written), validation, nonce and gas kept.
    function _rejected(Batch memory b, uint256 violation, string memory label) internal {
        bytes32[5] memory before = fiveSlots(acct);
        uint256 childBalance = address(child).balance;
        Outcome memory o = _handle(b, _cmd(violation, 0x161));
        assertFalse(o.success, string.concat(label, ": execution succeeded"));
        assertTrue(o.reasonFound, string.concat(label, ": no revert reason"));
        assertEq(o.reason, badState(), string.concat(label, ": exactly the four bytes of BadState()"));
        _assertValidationKept(o, label);
        assertFiveSlots(before, label);
        assertEq(stateWord() & MODE_PQ, 0, string.concat(label, ": MIGRA not undone"));
        assertEq(vm.load(acct, bytes32(MODULE_SLOT)), bytes32(0), string.concat(label, ": MODULE_SLOT"));
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), bytes32(0), string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), string.concat(label, ": sentinel"));
        assertEq(vm.load(address(child), bytes32(0)), bytes32(0), string.concat(label, ": the first call not undone"));
        assertEq(address(child).balance, childBalance, string.concat(label, ": balance of the child"));
    }

    function _case(uint256 violation, string memory label) internal {
        Batch memory b = _start();
        uint256 snap = vm.snapshotState();
        _control(b);
        assertTrue(vm.revertToState(snap), "snapshot");
        _rejected(b, violation, label);
    }

    // ------------------------------------------------------------------------------------------------------ L16

    /// @notice L16: the module sets LOCK at the return of the forward inside the batch.
    function test_FJ09L_L16_synthetic_BadState_lockRisesInTheBatch_wholeExecutionUndone() public {
        _case(LOCK, "L16 LOCK 0 -> 1");
    }

    // ------------------------------------------------------------------------------------------- L19 on L16

    function test_FJ09L_L19_synthetic_L16_BadState_anchoredFalls() public {
        _case(ANCHORED, "L19 batch, ANCHORED falls");
    }

    function test_FJ09L_L19_synthetic_L16_BadState_upgradedRises() public {
        _case(UPGRADED, "L19 batch, UPGRADED rises");
    }

    function test_FJ09L_L19_synthetic_L16_BadState_reserved61Rises() public {
        _case(uint256(1) << 61, "L19 batch, bit 61 rises");
    }

    function test_FJ09L_L19_synthetic_L16_BadState_modePqFalls() public {
        _case(MODE_PQ, "L19 batch, MODE_PQ falls");
    }

    // ------------------------------------------------------------------------------------------------ fixtures

    /// @notice A revert of an enclosing frame undoes the vm.store of the writer; without the revert the writes land.
    function test_FJ09L_fixtures_vmStoreInACallIsUndoneByTheRevert() public {
        StoreThenRevert holder = new StoreThenRevert();
        ModuleSlotWriter w = new ModuleSlotWriter(address(0xC0DE16), bytes32(uint256(0x16)));
        try holder.run(address(w), true) {
            assertTrue(false, "fixture: the reverting run succeeded");
        } catch {}
        assertEq(vm.load(address(holder), bytes32(MODULE_SLOT)), bytes32(0), "fixture: MODULE_SLOT kept after revert");
        assertEq(vm.load(address(holder), bytes32(MODULE_HASH_SLOT)), bytes32(0), "fixture: hash kept after revert");
        holder.run(address(w), false);
        assertEq(
            vm.load(address(holder), bytes32(MODULE_SLOT)),
            bytes32(uint256(0xC0DE16) | (uint256(1) << 160)),
            "fixture: MODULE_SLOT not written"
        );
        assertEq(vm.load(address(holder), bytes32(MODULE_HASH_SLOT)), bytes32(uint256(0x16)), "fixture: hash");
    }
}
