// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, ECert, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {UpgradedKit, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice The guards of the ERC-4337 execution port around MIGRA (spec §7.2, §7.8) and the validation outcome that
/// the EntryPoint reads (ERC-4337 v0.7):
/// - SEL_EXEC4337 on an account in PQ mode is refused with BadState() by the state guard, from the EntryPoint and from
///   any other caller, before any module lookup: no module slot is read and the module never runs;
/// - a call of a batch that migrates the account ends the batch (STOP_ON_PQ): MIGRA alone in its batch runs, and any
///   later call of the same batch reverts the whole batch with BadState(), the MIGRA included;
/// - validateUserOp answers 1 for a bad signature, which the EntryPoint reports as AA24; an operation whose
///   verificationGasLimit is too low never reaches AA24, because the EntryPoint refuses it on its own gas check (AA26)
///   or because the account frame itself runs out of gas (AA23).
/// @dev Forced in fixture: migratedAccount() writes the state that a MIGRA leaves. The MIGRA of the STOP_ON_PQ test is
/// real, run through the account and its cold runtime; only the SLH-DSA verdicts come from a declared test double, and
/// the PQ root of the born account is written by the test.
contract ModePqExec4337GuardsTest is UpgradedKit {
    bytes private constant OUT = hex"e4337e0011223344";

    /// @dev A call target with no code and no balance: a zero-value call to it runs and leaves nothing.
    address private constant TRAILING = address(uint160(0xBEEF));
    uint32 private constant TRAILING_CALL_GAS = 50_000;
    /// @dev Signed budget of the call of the account to itself that carries the MIGRA.
    uint32 private constant MIGRA_CALL_GAS = 5_000_000;

    /// @dev The only function of the SLH-DSA verifier that the checks contract calls.
    bytes4 private constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
    bytes32 private constant PQ_KEY_SEED = keccak256("glaux.test.exec4337Guards.slh");

    /// @dev Gas limits of the user operations. Fees are zero, so no prefund is due.
    uint256 private constant VERIFICATION_GAS = 3_000_000;
    uint256 private constant CALL_GAS = 8_000_000;
    /// @dev Upper end of the verificationGasLimit values for which a lack of gas can never read as AA24: below it, the
    /// 1/64 of gas that the account keeps around a failed inner verification is less than the first-use nonce store
    /// that the EntryPoint adds inside the window of its AA26 check.
    uint256 private constant LOW_GAS_CEILING = 1_000_000;

    bytes4 private constant FAILED_OP_WITH_REVERT = bytes4(keccak256("FailedOpWithRevert(uint256,string,bytes)"));

    // ================================================================================ SEL_EXEC4337 in PQ mode

    /// @notice On a migrated account with an admissible module, a well-formed SEL_EXEC4337 body (the account's own
    /// commitment and update nonce, one benign call) is refused with BadState() from the EntryPoint and from every
    /// other caller, at value zero and positive. The state guard decides before any module lookup: no module slot is
    /// read, the module is neither called nor delegated to, no call of the batch runs and nothing changes. Control:
    /// the same bytes from the EntryPoint run once MODE_PQ is cleared, so the body itself is valid.
    function test_modePq_execute4337_refusedFromEntryPointAndForeignCallers_moduleUntouched() public {
        address acct = migratedAccount();
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 1);
        assertEq(stateOf(acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED | MODE_PQ, "setup: flags");
        bytes memory data = _bodyFor(acct, _oneCall(TRAILING));

        address[4] memory callers = [ENTRYPOINT, CALLER, address(this), acct];
        for (uint256 i = 0; i < callers.length; i++) {
            for (uint256 v = 0; v < 2; v++) {
                string memory tag =
                    string.concat("caller ", vm.toString(callers[i]), v == 0 ? ", no value" : ", with value");
                _refusedBeforeModule(acct, module, PortCall(callers[i], data), v * 7 wei, tag);
            }
        }

        setWord(acct, stateOf(acct) & ~MODE_PQ);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, PortCall(ENTRYPOINT, data), 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (!ok) _logObserved("control", ok, ret);
        assertTrue(ok, "control: the body was refused with MODE_PQ clear");
        assertEq(ret.length, 0, "control: returndata");
        assertEq(_accesses(a, TRAILING, VmSafe.AccountAccessKind.Call), 1, "control: the batch did not run");
        assertEq(_touches(a, module), 0, "control: the module was reached");
        assertEq(moduleSlotAccesses(a, acct), 0, "control: a module slot was read");
    }

    // ========================================================================================= STOP_ON_PQ

    /// @notice STOP_ON_PQ (spec §7.2): a batch authorized by the classical keys ends where one of its calls migrated
    /// the account. A real MIGRA with an admissible module, carried by a call of the account to itself:
    /// - followed by a benign call, the batch reverts with BadState() before the second call is read. The MIGRA ran and
    ///   wrote the module pair, and its writes are undone with the batch: MODE_PQ stays clear, the module slots are
    ///   unchanged, and the trailing target is never touched;
    /// - alone in its batch, it runs: MODE_PQ is set, the module pair is installed with epoch 1, and from then on
    ///   SEL_EXEC4337 is closed.
    /// Control: the same trailing call after a call that does not migrate runs.
    /// @dev Declared test double: every verifyPure call to the SLH-DSA verifier returns 1.
    function test_stopOnPq_migraEndsTheBatch_aloneMigrates_trailingCallRevertsAtomically() public {
        (BBirth memory b, address module, bytes memory migra) = _migraReady(0x4337a1);
        uint16 un = uint16(stateOf(b.acct) >> 40);
        uint256 st0 = stateOf(b.acct);
        uint256[4] memory slots = snapshotSlots(b.acct);

        ECall[] memory benign = new ECall[](2);
        benign[0] = _trailingCall();
        benign[1] = _trailingCall();
        startDiff();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(GlauxEncoder.opExec4337(b.c, un, benign));
        Vm.AccountAccess[] memory a = stopDiff();
        if (!ok) _logObserved("control", ok, ret);
        assertTrue(ok, "control: two benign calls were refused");
        assertEq(_accesses(a, TRAILING, VmSafe.AccountAccessKind.Call), 2, "control: calls to the trailing target");
        assertSlotsUnchanged(b.acct, slots);

        ECall[] memory two = new ECall[](2);
        two[0] = ECall(b.acct, 0, MIGRA_CALL_GAS, migra);
        two[1] = _trailingCall();
        startDiff();
        vm.prank(ENTRYPOINT);
        (ok, ret) = b.acct.call(GlauxEncoder.opExec4337(b.c, un, two));
        a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved("MIGRA, then a call", ok, ret);
        assertFalse(ok, "the call after the MIGRA ran");
        assertEq(ret, errBadState(), "revert data is not BadState()");
        assertEq(_selfCalls(a, b.acct, SEL_MIGRA), 1, "the MIGRA of the first call was not issued");
        assertGe(slotWrites(a, b.acct, MODULE_SLOT), 1, "the MIGRA did not write the module pair before the refusal");
        assertEq(_touches(a, TRAILING), 0, "the trailing target was touched");
        assertSlotsUnchanged(b.acct, slots);
        assertEq(stateOf(b.acct) & MODE_PQ, 0, "MODE_PQ after the refused batch");

        ECall[] memory one = new ECall[](1);
        one[0] = two[0];
        vm.prank(ENTRYPOINT);
        (ok, ret) = b.acct.call(GlauxEncoder.opExec4337(b.c, un, one));
        if (!ok) _logObserved("MIGRA alone", ok, ret);
        assertTrue(ok, "the batch with the MIGRA alone was refused");
        assertEq(ret.length, 0, "returndata of the batch with the MIGRA alone");
        assertEq(stateOf(b.acct), st0 | MODE_PQ, "state word after the MIGRA");
        assertEq(pqRootOf(b.acct), bytes32(slots[1]), "PQ root after the MIGRA");
        assertEq(moduleWordOf(b.acct), uint256(uint160(module)) | (uint256(1) << 160), "module word after the MIGRA");
        assertEq(moduleHashOf(b.acct), module.codehash, "module hash after the MIGRA");

        expectExec4337Closed(b.acct, module, "SEL_EXEC4337 after the MIGRA");
    }

    // ============================================================================ AA24 versus a lack of gas

    /// @notice A bad signature and a low verificationGasLimit are told apart (ERC-4337 v0.7):
    /// - a corrupted signature at the full limit: validateUserOp returns exactly 1 without reverting, and handleOps
    ///   reverts with FailedOp(0, "AA24 signature error");
    /// - the valid signature at half and at a quarter of the gas that the validation uses: validateUserOp never
    ///   returns the real validationData (an inner verification that runs out of gas makes it answer 1, or the
    ///   account frame itself runs out of gas), and handleOps reverts with AA26 over verificationGasLimit or with
    ///   AA23 reverted, never with AA24.
    /// Control: the valid operation at the full limit validates directly and runs through handleOps.
    function test_validateUserOp_badSignatureIsAA24_lowVerificationGasIsNot() public {
        BBirth memory b = _curveAccount(0x4337c1);
        ECall[] memory cs = _oneCall(TRAILING);
        PackedUserOperation memory op = _curveOp(b, cs, VERIFICATION_GAS);
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, h, 0));
        uint256 vd = uint256(_opValidUntil()) << 160;

        // Warm the account once, then measure one validation as the EntryPoint. Validation writes nothing.
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(data);
        assertTrue(ok, "setup: validateUserOp reverted");
        assertEq(ret, abi.encode(vd), "setup: validationData of the valid operation");
        vm.prank(ENTRYPOINT);
        uint256 g0 = gasleft();
        (ok, ret) = b.acct.call(data);
        uint256 used = g0 - gasleft();
        assertTrue(ok, "setup: validateUserOp reverted");
        assertEq(ret, abi.encode(vd), "setup: validationData of the valid operation");
        assertLt(used, LOW_GAS_CEILING, "setup: validation gas");
        emit log_named_uint("validateUserOp gas, secp256k1 2-of-3", used);

        PackedUserOperation memory bad = _corrupted(op);
        vm.prank(ENTRYPOINT);
        (ok, ret) = b.acct.call(abi.encodeCall(IGlauxAccount.validateUserOp, (bad, h, 0)));
        assertTrue(ok, "a bad signature made validateUserOp revert");
        assertEq(ret, abi.encode(uint256(1)), "a bad signature did not give validationData 1");
        (ok, ret) = flowHandleOps(bad);
        if (ok) _logObserved("bad signature", ok, ret);
        assertFalse(ok, "handleOps accepted a bad signature");
        assertEq(ret, _failedOp("AA24 signature error"), "a bad signature is not AA24");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 0, "EntryPoint nonce after the bad signature");

        uint256[2] memory limits = [used / 2, used / 4];
        for (uint256 i = 0; i < limits.length; i++) {
            _lowGasNotSignatureError(b, cs, limits[i], vd);
        }

        (ok, ret) = flowHandleOps(op);
        if (!ok) _logObserved("control", ok, ret);
        assertTrue(ok, "control: handleOps reverted at the full limit");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 1, "control: EntryPoint nonce");
    }

    // ==================================================================================================== helpers

    /// @dev SEL_EXEC4337 from `pc.from` with `value` on an account in PQ mode: exactly BadState(), no module slot read,
    /// no record of the module (call, delegation or code read), the only DELEGATECALL is the clone's, no call of the
    /// batch, no storage write, and nothing changes: a value sent goes back.
    function _refusedBeforeModule(address acct, address module, PortCall memory pc, uint256 value, string memory tag)
        private
    {
        if (pc.from.balance < value) vm.deal(pc.from, value);
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, value);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": execute4337 succeeded"));
        assertEq(ret, errBadState(), string.concat(tag, ": revert data is not BadState()"));
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": a module slot was read"));
        assertEq(_touches(a, module), 0, string.concat(tag, ": the module was called or delegated to"));
        assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(_touches(a, TRAILING), 0, string.concat(tag, ": a call of the batch ran"));
        assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
        assertPhoto(acct, before, tag);
    }

    /// @dev The valid operation re-signed with verificationGasLimit `limit`. Directly, with exactly `limit` gas, the
    /// account never returns the real validationData: when it returns, the answer is 1. Through handleOps the bundle
    /// reverts with AA26 or AA23, never AA24, and the EntryPoint nonce does not move.
    function _lowGasNotSignatureError(BBirth memory b, ECall[] memory cs, uint256 limit, uint256 vd) private {
        string memory tag = string.concat("verificationGasLimit ", vm.toString(limit));
        PackedUserOperation memory op = _curveOp(b, cs, limit);
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);

        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call{gas: limit}(abi.encodeCall(IGlauxAccount.validateUserOp, (op, h, 0)));
        assertTrue(keccak256(ret) != keccak256(abi.encode(vd)), string.concat(tag, ": validated below its gas"));
        if (ok) assertEq(ret, abi.encode(uint256(1)), string.concat(tag, ": direct answer"));

        uint256 nonce = IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0);
        (ok, ret) = flowHandleOps(op);
        _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": handleOps went through"));
        assertTrue(
            keccak256(ret) != keccak256(_failedOp("AA24 signature error")),
            string.concat(tag, ": a lack of gas was reported as AA24")
        );
        bool overLimit = keccak256(ret) == keccak256(_failedOp("AA26 over verificationGasLimit"));
        assertTrue(
            overLimit || _isFailedOpWithRevert(ret, "AA23 reverted"), string.concat(tag, ": neither AA26 nor AA23")
        );
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), nonce, string.concat(tag, ": EntryPoint nonce"));
    }

    /// @dev A born account (n = 3, secp256k1 voters at seats 0 and 1, kinds 3 and 4) with MODE_PQ off, its PQ root
    /// forced to the two-fingerprint vector of `_pqVector`, the SLH-DSA verdicts stubbed to 1, and the SEL_MIGRA
    /// bytes that install a fresh admissible module.
    function _migraReady(uint256 seed) private returns (BBirth memory b, address module, bytes memory migra) {
        b = makeBirth(3, [uint8(3), 4, 3, 0], seed);
        bornAccount(b);
        vm.deal(b.acct, 10 ether);
        EPqOpening memory v = _pqVector();
        vm.store(b.acct, bytes32(PQ_ROOT_SLOT), GlauxRef.pqRoot(v.pqEpoch, v.keyIds));
        vm.mockCall(SLH_VERIFIER_ADDR, abi.encodePacked(VERIFY_PURE), abi.encode(uint256(1)));
        module = deployModule(conformantPlan(OUT));
        migra = GlauxEncoder.opMigra(new ECert[](0), v, module, module.codehash, _pqLeg(0, 0), _pqLeg(1, 1));
        assertEq(stateOf(b.acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED, "setup: curve-mode flags");
        assertEq(moduleWordOf(b.acct), 0, "setup: a module is installed");
    }

    /// @dev An opaque 32-byte SLH-DSA public key. Its fingerprint is keccak256 of its 32 bytes.
    function _pqKey(uint256 keyNo) private pure returns (bytes32) {
        return keccak256(abi.encode(PQ_KEY_SEED, keyNo));
    }

    /// @dev Epoch 1, the fingerprints of keys 0 and 1 at positions 0 and 1.
    function _pqVector() private pure returns (EPqOpening memory v) {
        v.pqEpoch = 1;
        v.keyIds[0] = keccak256(abi.encodePacked(_pqKey(0)));
        v.keyIds[1] = keccak256(abi.encodePacked(_pqKey(1)));
    }

    /// @dev A PqSig of key `keyNo` at position `index`, with a zero signature of the full length.
    function _pqLeg(uint8 index, uint256 keyNo) private pure returns (EPqSig memory) {
        return EPqSig(index, _pqKey(keyNo), new bytes(GlauxEncoder.SLH_SIG_BYTES));
    }

    /// @dev A real birth through GlauxEntry (n = 3, two secp256k1 voters at seats 0 and 1), funded and with a deposit
    /// on the EntryPoint, in curve mode.
    function _curveAccount(uint256 seed) private returns (BBirth memory b) {
        b = makeBirth(3, [uint8(3), 4, 3, 0], seed);
        bornAccount(b);
        vm.deal(b.acct, 10 ether);
        IEntryPoint(ENTRYPOINT).depositTo{value: 1 ether}(b.acct);
        assertEq(stateOf(b.acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED, "setup: curve-mode flags");
    }

    /// @dev A userOp of `b` for the batch `cs` at the current EntryPoint nonce, signed by seats 0 and 1 on the userOp
    /// family with the current commitment and update nonce, with verificationGasLimit `verificationGas`. Zero fees.
    function _curveOp(BBirth memory b, ECall[] memory cs, uint256 verificationGas)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = b.acct;
        op.nonce = IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0);
        op.callData = GlauxEncoder.opExec4337(b.c, uint16(stateOf(b.acct) >> 40), cs);
        op.accountGasLimits = bytes32((verificationGas << 128) | CALL_GAS);
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        uint40 vu = _opValidUntil();
        op.signature = sigPrefix(b, 0, 1, vu, userOpVote(b.acct, h, vu));
    }

    function _opValidUntil() private view returns (uint40) {
        return uint40(block.timestamp + 1 days);
    }

    /// @dev A deep copy of the operation with the last bit of its signature flipped: the second curve vote no longer
    /// verifies. The userOp hash does not cover the signature, so it is unchanged. `op` itself is left intact.
    function _corrupted(PackedUserOperation memory op) private pure returns (PackedUserOperation memory bad) {
        bad = abi.decode(abi.encode(op), (PackedUserOperation));
        bytes memory sig = bytes.concat(op.signature);
        sig[sig.length - 1] ^= 0x01;
        bad.signature = sig;
    }

    /// @dev SEL_EXEC4337 || the commitment and update nonce of the state word of `acct` || Calls.
    function _bodyFor(address acct, ECall[] memory cs) private view returns (bytes memory) {
        uint256 st = stateOf(acct);
        return GlauxEncoder.opExec4337(bytes32(st & COMMITMENT_FIELD), uint16(st >> 40), cs);
    }

    function _trailingCall() private pure returns (ECall memory) {
        return ECall(TRAILING, 0, TRAILING_CALL_GAS, "");
    }

    function _oneCall(address to) private pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(to, 0, TRAILING_CALL_GAS, "");
    }

    /// @dev Records of any kind but Resume whose account is `x`: calls, delegations to its code, balance and code
    /// reads. Zero means that `x` was not touched at all.
    function _touches(Vm.AccountAccess[] memory a, address x) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account == x && a[i].kind != VmSafe.AccountAccessKind.Resume) n++;
        }
    }

    /// @dev Records of exactly `kind` whose account is `x`.
    function _accesses(Vm.AccountAccess[] memory a, address x, VmSafe.AccountAccessKind kind)
        private
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account == x && a[i].kind == kind) n++;
        }
    }

    /// @dev CALLs of `acct` to itself whose calldata starts with `sel`, reverted ones included.
    function _selfCalls(Vm.AccountAccess[] memory a, address acct, bytes4 sel) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind != VmSafe.AccountAccessKind.Call || a[i].accessor != acct || a[i].account != acct) continue;
            if (a[i].data.length >= 4 && bytes4(a[i].data) == sel) n++;
        }
    }

    /// @dev FailedOp(0, reason) of the EntryPoint.
    function _failedOp(string memory reason) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), reason);
    }

    /// @dev Whether `ret` is FailedOpWithRevert(0, reason, any inner revert data).
    function _isFailedOpWithRevert(bytes memory ret, string memory reason) private pure returns (bool) {
        if (ret.length < 4 || bytes4(ret) != FAILED_OP_WITH_REVERT) return false;
        bytes memory args = new bytes(ret.length - 4);
        for (uint256 i = 0; i < args.length; i++) {
            args[i] = ret[i + 4];
        }
        (uint256 opIndex, string memory got,) = abi.decode(args, (uint256, string, bytes));
        return opIndex == 0 && keccak256(bytes(got)) == keccak256(bytes(reason));
    }
}
