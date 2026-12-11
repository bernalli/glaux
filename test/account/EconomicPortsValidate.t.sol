// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {EconomicPortsKit} from "./EconomicPortsKit.sol";
import {ValidationDispatchModel, ValidationObservation, ValidationOutcome} from "./ValidationDispatchModel.sol";

/// @notice validateUserOp called directly as the EntryPoint (spec §7.2): the order of the steps of the userOp branch
/// of the decoder with the outcome and the prefund of the wrapper at each rung, no write on a born account whatever
/// the input, the prefund call whose result is ignored, the ABI dispatch boundary and the three gas outcomes.
/// @dev Bundles through the EntryPoint runtime are in the bundle test file. Every curve vote comes from the kit.
contract EconomicPortsValidateTest is EconomicPortsKit {
    bytes32 private constant UOH = keccak256("glaux.ports.userOpHash");
    uint256 private constant MISSING = 0.01 ether;

    // ============================================================================== order of the steps (§7.2)

    /// @notice Spec §7.2 (decodeValidation, mode 1, and validateUserOp). Decoder order: state guard, LOCK, split of
    /// the signature, exact parse of callData, birth suffix (grammar, then CREATE2 address), validUntil != 0, expected
    /// fields and commitment, pair. Each rung keeps the defects of the later steps and adds an earlier one: the
    /// decoder reverts with the error of the earliest failing step; validateUserOp returns 1 without revert, with
    /// value zero and with a positive value, which stays credited. The prefund follows the wrapper: it is offered on
    /// the ANCHORED account once the split succeeded, and never when a state flag or the split stops the wrapper.
    function test_VALIDATE_ladder_firstFailingStepDecides() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x4337);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        bytes memory cd = _exec(b.c, 0);

        // Control: no defect.
        bytes memory good = pUoSig(b, 0, 1, vu, UOH);
        _expectDecodeOk(b.acct, 1, cd, good, UOH, _vd(vu), 0, 0);
        _rung(b.acct, cd, good, _vd(vu), true);

        // Pair only: seat 1 votes for another userOp.
        bytes memory badAuth = _oneWrongVote(b, vu);
        _expectDecodeErr(b.acct, 1, cd, badAuth, UOH, errBadAuth());
        _rung(b.acct, cd, badAuth, 1, true);

        // Commitment and pair: the opening is altered and expectedConfig names the altered opening.
        (bytes memory badOpening, bytes32 cAlt) = _alterX(b, 0, 1, badAuth);
        _expectDecodeErr(b.acct, 1, _exec(cAlt, 0), badOpening, UOH, errBadConfig());
        _rung(b.acct, _exec(cAlt, 0), badOpening, 1, true);
        // Expected update nonce, with a valid opening and the pair defect.
        _expectDecodeErr(b.acct, 1, _exec(b.c, 1), badAuth, UOH, errBadConfig());
        _rung(b.acct, _exec(b.c, 1), badAuth, 1, true);

        _ladderUpperRungs(b, cd);
        // The account still validates the control after all the negatives.
        _rung(b.acct, cd, good, _vd(vu), true);
    }

    function _ladderUpperRungs(BBirth memory b, bytes memory cd) private {
        // validUntil zero, expected fields and pair.
        bytes memory zero = _oneWrongVote(b, 0);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 1), zero, UOH, errExpired());
        _rung(b.acct, _exec(b.c, 1), zero, 1, true);

        // A complete birth segment of another address, on top: CREATE2 mismatch.
        bytes memory foreign = bytes.concat(zero, makeBirth(3, _k(3, 4, 1, 0), W_OTHER_SEED).segment);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 1), foreign, UOH, errBadConfig());
        _rung(b.acct, _exec(b.c, 1), foreign, 1, true);
        // A suffix that is not a BirthSegment, on top of validUntil zero.
        bytes memory malformed = bytes.concat(zero, hex"02");
        _expectDecodeErr(b.acct, 1, _exec(b.c, 1), malformed, UOH, errBadEncoding());
        _rung(b.acct, _exec(b.c, 1), malformed, 1, true);

        // One byte after Calls, on top of the foreign segment: the exact parse of callData precedes the suffix.
        bytes memory cdExtra = bytes.concat(_exec(b.c, 1), hex"00");
        _expectDecodeErr(b.acct, 1, cdExtra, foreign, UOH, errBadEncoding());
        _rung(b.acct, cdExtra, foreign, 1, true);

        // The ordinary prefix cut by one byte: the split fails, the wrapper stops before the prefund.
        bytes memory cut = _cut(zero, zero.length - 1);
        _expectDecodeErr(b.acct, 1, cdExtra, cut, UOH, errBadEncoding());
        _rung(b.acct, cdExtra, cut, 1, false);

        // LOCK, then MODE_PQ, on top of everything: the state guard comes first and no prefund is offered.
        uint256 st0 = stateOf(b.acct);
        uint256[3] memory flags = [LOCK, MODE_PQ, LOCK | MODE_PQ];
        for (uint256 i = 0; i < flags.length; i++) {
            vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | flags[i]));
            _expectDecodeErr(b.acct, 1, cdExtra, foreign, UOH, errBadState());
            _expectDecodeErr(b.acct, 1, cd, pUoSig(b, 0, 1, _vu(), UOH), UOH, errBadState());
            _rung(b.acct, cd, pUoSig(b, 0, 1, _vu(), UOH), 1, false);
        }
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
    }

    /// @dev validateUserOp from the EntryPoint with value 0 and 1 wei: the expected validationData, no storage write
    /// (reverted ones included), no log of the account, and the prefund paid exactly once or not at all.
    function _rung(address acct, bytes memory cd, bytes memory sig, uint256 vd, bool paid) private {
        for (uint256 value = 0; value < 2; value++) {
            uint256[4] memory before = snapshotSlots(acct);
            VRun memory r = _validate(acct, ENTRYPOINT, value, _userOp(acct, cd, sig), UOH, MISSING);
            assertEq(r.vd, vd, "validationData");
            assertEq(countWrites(r.diff, acct, true), 0, "storage write in validation");
            assertNoLogsFrom(r.logs, acct);
            assertSlotsUnchanged(acct, before);
            if (paid) _assertPaid(r, acct, MISSING);
            else _assertNotPaid(r, acct);
        }
    }

    /// @dev Seat 0 votes for UOH, seat 1 for another userOp hash, both with validUntil `vu`.
    function _oneWrongVote(BBirth memory b, uint40 vu) private pure returns (bytes memory) {
        return rawPrefix(
            b,
            0,
            1,
            vu,
            castVote(b, 0, userOpVote(b.acct, UOH, vu)),
            castVote(b, 1, userOpVote(b.acct, keccak256("another userOp"), vu))
        );
    }

    // ============================================================================ no write on a born account

    /// @notice Spec §7.2 and §5.5: on a born account validation writes nothing, emits nothing and never reverts,
    /// whatever the caller, the signature, the callData and the amount asked. validationData is validUntil << 160 only
    /// for the complete valid operation from the EntryPoint, 1 otherwise. The prefund is one CALL of exactly `missing`
    /// to the EntryPoint when the caller is the EntryPoint, the split of the signature succeeded and missing != 0, and
    /// no CALL otherwise. The split verdict is taken from mode 0 of the decoder, which defines it.
    function testFuzz_VALIDATE_bornAccount_noWriteNoRevert(
        bytes memory junk,
        uint64 missing,
        bool fromEntryPoint,
        uint8 shape
    ) public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xf337);
        // More than any uint64 amount, so that the prefund CALL itself cannot fail for lack of balance.
        vm.deal(b.acct, 100 ether);
        FuzzOp memory f = _fuzzOp(b, junk, shape);
        uint256[4] memory before = snapshotSlots(b.acct);
        VRun memory r =
            _validate(b.acct, fromEntryPoint ? ENTRYPOINT : CALLER, 0, _userOp(b.acct, f.cd, f.sig), UOH, missing);
        assertEq(r.vd, f.valid && fromEntryPoint ? f.vd : 1, "validationData");
        assertEq(countWrites(r.diff, b.acct, true), 0, "storage write in validation");
        assertNoLogsFrom(r.logs, b.acct);
        assertSlotsUnchanged(b.acct, before);
        // v0.6.0: on a born account, callData that does not start with SEL_EXEC4337 never reaches the native decoder.
        if (fromEntryPoint && missing != 0 && _isNativeExec(f.cd) && _splits(b.acct, f.sig)) {
            _assertPaid(r, b.acct, missing);
        } else {
            _assertNotPaid(r, b.acct);
        }
    }

    /// @dev The wrapper's native rung: callData of at least four bytes that starts with SEL_EXEC4337.
    function _isNativeExec(bytes memory cd) private pure returns (bool) {
        return cd.length >= 4 && bytes4(cd) == SEL_EXEC4337;
    }

    struct FuzzOp {
        bytes sig;
        bytes cd;
        bool valid;
        uint256 vd;
    }

    /// @dev Shape 0: junk signature and junk callData. Shape 1: valid signature, junk callData. Shape 2: valid
    /// signature followed by junk, valid callData. Shape 3: the valid operation.
    function _fuzzOp(BBirth memory b, bytes memory junk, uint8 shape) private view returns (FuzzOp memory f) {
        uint40 vu = _vu();
        f.vd = _vd(vu);
        f.sig = pUoSig(b, 0, 2, vu, UOH);
        f.cd = _exec(b.c, 0);
        f.valid = true;
        if (shape % 4 == 0) {
            f.sig = junk;
            f.cd = junk;
            f.valid = false;
        } else if (shape % 4 == 1) {
            f.cd = junk;
            f.valid = false;
        } else if (shape % 4 == 2) {
            f.sig = bytes.concat(f.sig, junk);
            f.valid = junk.length == 0;
        }
    }

    /// @dev Mode 0 of the decoder on `sig`: success with a boundary inside the signature and a coherent tail length.
    function _splits(address acct, bytes memory sig) private view returns (bool) {
        (bool ok, bytes memory ret) = acct.staticcall(_decodeData(0, "", sig, 0));
        if (!ok || ret.length != 96) return false;
        (uint256 end, uint256 tail,) = abi.decode(ret, (uint256, uint256, uint256));
        return end <= sig.length && tail == sig.length - end;
    }

    // ================================================================================================ prefund

    /// @notice Spec §7.2 (the prefund CALL has output size zero and its success is ignored): an EntryPoint that
    /// answers the receipt with 4096 bytes of returndata, or reverts with 4096 bytes, does not change the outcome:
    /// one word, the same validationData, for a valid and for an invalid operation.
    function test_VALIDATE_prefund_returndataOfTheCallIgnored() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x9fd);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        bytes memory cd = _exec(b.c, 0);
        PackedUserOperation memory good = _userOp(b.acct, cd, pUoSig(b, 0, 1, vu, UOH));
        PackedUserOperation memory bad = _userOp(b.acct, cd, pUoSig(b, 0, 1, vu, keccak256("another userOp")));

        vm.etch(ENTRYPOINT, hex"6110005ff3"); // RETURN(0, 4096)
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, good, UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData, long returndata");
        _assertPaid(r, b.acct, MISSING);
        r = _validate(b.acct, ENTRYPOINT, 0, bad, UOH, MISSING);
        assertEq(r.vd, 1, "validationData of the invalid operation, long returndata");
        _assertPaid(r, b.acct, MISSING);

        vm.etch(ENTRYPOINT, hex"6110005ffd"); // REVERT(0, 4096)
        uint256 balance = b.acct.balance;
        r = _validate(b.acct, ENTRYPOINT, 0, good, UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData, long revert data");
        assertEq(_prefundCalls(r.diff, b.acct), 1, "one prefund attempt");
        r = _validate(b.acct, ENTRYPOINT, 0, bad, UOH, MISSING);
        assertEq(r.vd, 1, "validationData of the invalid operation, long revert data");
        assertEq(_prefundCalls(r.diff, b.acct), 1, "one prefund attempt");
        assertEq(b.acct.balance, balance, "account balance after two refused payments");
    }

    // ============================================================================================ ABI dispatch

    /// @notice Spec §7.3. Both callers face the same tuple-head bounds. Internal field bounds matter only when
    /// the EntryPoint path actually reads the field.
    function test_dispatch_validate_headAndReadFieldBounds_byCaller() public {
        (BBirth memory b, bytes memory canon, uint256 vd) = _validOpCalldata(0xab4);
        _abiControl(b.acct, canon, vd);
        ValidationDispatchModel model = new ValidationDispatchModel(pSlice(canon, 4, canon.length - 4), vd, true);
        for (uint256 m = 0; m < 2; m++) {
            _readBounds(b.acct, _patched(canon, 68, m * MISSING), model);
        }
    }

    function _readBounds(address acct, bytes memory data, ValidationDispatchModel model) private {
        uint256 s = 4 + _wordAt(data, 4);
        uint256 sigAt = s + _wordAt(data, s + 256);
        uint256 cdAt = s + _wordAt(data, s + 96);
        uint256[4] memory far = [data.length, uint256(1) << 64, uint256(1) << 255, type(uint256).max];
        ValidationOutcome memory refused;
        for (uint256 i = 0; i < far.length; i++) {
            _checkPair(acct, _patched(data, 4, far[i]), false, refused);
            _checkPair(acct, _patched(data, cdAt, far[i]), true, refused);
            _checkPair(acct, _patched(data, sigAt, far[i]), true, refused);
            if (far[i] == uint256(1) << 255) continue;
            uint256[2] memory fields = [s + 96, s + 256];
            for (uint256 j = 0; j < fields.length; j++) {
                bytes memory row = _patched(data, fields[j], far[i]);
                ValidationOutcome memory expected = refused;
                if (far[i] == type(uint256).max) expected = model.entryPointOutcome(row);
                _checkPair(acct, row, true, expected);
            }
        }
        _checkPair(acct, _patched(data, 4, data.length - 4 - 32), false, refused);
        _checkPair(acct, _patched(data, s + 256, data.length - s), true, refused);
        uint256 padded = (_wordAt(data, sigAt) + 31) / 32 * 32;
        _checkPair(acct, _patched(data, sigAt, padded + 1), true, refused);
        _checkPair(acct, _cut(data, data.length - 32), true, refused);
    }

    /// @notice Spec §7.3. An empty signature stops the split. Empty callData is not SEL_EXEC4337: on a born account
    /// without a module the wrapper answers 1 before the split and offers no prefund (v0.6.0).
    function test_dispatch_validate_topBitFieldOffset_readsEmpty_byCaller() public {
        (BBirth memory b, bytes memory canon, uint256 vd) = _validOpCalldata(0xab7);
        _abiControl(b.acct, canon, vd);
        uint256 s = 4 + _wordAt(canon, 4);
        for (uint256 m = 0; m < 2; m++) {
            uint256 missing = m * MISSING;
            bytes memory data = _patched(canon, 68, missing);
            for (uint256 i = 0; i < 2; i++) {
                uint256 offset = (uint256(1) << 255) + i * 32;
                _checkPair(b.acct, _patched(data, s + 96, offset), true, ValidationOutcome(true, 1, 0));
                _checkPair(b.acct, _patched(data, s + 256, offset), true, ValidationOutcome(true, 1, 0));
            }
        }
    }

    /// @notice Spec §7.3. Neither validation nor prefund depends on the two ignored fields.
    function test_dispatch_validate_ignoredFieldOffset_outcomeUnchanged() public {
        (BBirth memory b, bytes memory canon, uint256 vd) = _validOpCalldata(0xab5);
        uint256 s = 4 + _wordAt(canon, 4);
        uint256[3] memory far = [canon.length, uint256(1) << 64, type(uint256).max];
        for (uint256 m = 0; m < 2; m++) {
            bytes memory data = _patched(canon, 68, m * MISSING);
            ValidationOutcome memory control = ValidationOutcome(true, vd, m * MISSING);
            _checkPair(b.acct, data, true, control);
            for (uint256 i = 0; i < far.length; i++) {
                _checkPair(b.acct, _patched(data, s + 64, far[i]), true, control);
                _checkPair(b.acct, _patched(data, s + 224, far[i]), true, control);
            }
        }
    }

    function _checkPair(address acct, bytes memory data, bool headAdmitted, ValidationOutcome memory expected) private {
        _checkDispatch(acct, CALLER, data, ValidationOutcome(headAdmitted, 1, 0));
        _checkDispatch(acct, ENTRYPOINT, data, expected);
    }

    function _checkDispatch(address acct, address caller, bytes memory data, ValidationOutcome memory expected)
        private
    {
        uint256[4] memory slots = snapshotSlots(acct);
        VRun memory r;
        r.acctBefore = acct.balance;
        r.epBefore = ENTRYPOINT.balance;
        vm.recordLogs();
        startDiff();
        vm.prank(caller);
        (bool ok, bytes memory ret) = acct.call(data);
        r.diff = stopDiff();
        r.logs = vm.getRecordedLogs();
        assertTrue(ValidationObservation.matches(expected, ok, ret, _prefundCalls(r.diff, acct)), "dispatch outcome");
        if (!ok) assertFalse(isAccountError(ret), "account error instead of a dispatcher revert");
        assertEq(countWrites(r.diff, acct, true), 0, "validation wrote an account slot");
        assertNoLogsFrom(r.logs, acct);
        assertSlotsUnchanged(acct, slots);
        if (expected.prefund == 0) {
            _assertNotPaid(r, acct);
            assertEq(r.logs.length, 0, "unexpected log without prefund");
        } else {
            _assertPaid(r, acct, expected.prefund);
        }
    }

    /// @notice Spec §7.2: with ABI-valid calldata the wrapper never reverts. A declared signature length one byte
    /// shorter, or one byte longer inside the padding, is ABI-valid: validationData 1, no revert. The shorter one
    /// fails the split (no prefund); the longer one has a one-byte tail that is not a birth segment (prefund offered).
    function test_dispatch_validate_validAbiVariants_wrapperOutcome() public {
        (BBirth memory b, bytes memory data, uint256 vd) = _validOpCalldata(0xab6);
        _abiControl(b.acct, data, vd);
        uint256 s = 4 + _wordAt(data, 4);
        uint256 lenAt = s + _wordAt(data, s + 256);
        uint256 sigLen = _wordAt(data, lenAt);
        assertTrue(sigLen % 32 != 0, "setup: the signature tail has padding");

        uint256 balance = b.acct.balance;
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(_patched(data, lenAt, sigLen - 1));
        assertTrue(ok, "validateUserOp reverted on ABI-valid calldata (shorter signature)");
        assertEq(ret, abi.encode(uint256(1)), "validationData (shorter signature)");
        assertEq(b.acct.balance, balance, "prefund paid although the split failed");

        vm.prank(ENTRYPOINT);
        (ok, ret) = b.acct.call(_patched(data, lenAt, sigLen + 1));
        assertTrue(ok, "validateUserOp reverted on ABI-valid calldata (longer signature)");
        assertEq(ret, abi.encode(uint256(1)), "validationData (longer signature)");
        assertEq(b.acct.balance, balance - MISSING, "prefund after a successful split");
    }

    /// @dev A born, funded account and the canonical ABI encoding of validateUserOp for a valid operation.
    function _validOpCalldata(uint256 seed) private returns (BBirth memory b, bytes memory data, uint256 vd) {
        b = _born(3, _k(3, 4, 1, 0), seed);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), pUoSig(b, 0, 1, vu, UOH));
        data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, UOH, MISSING));
        vd = _vd(vu);
    }

    /// @dev The untouched encoding validates (in a snapshot, so that the prefund does not move the balances).
    function _abiControl(address acct, bytes memory data, uint256 vd) private {
        uint256 snap = vm.snapshotState();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call(data);
        assertTrue(ok, "control: canonical calldata reverted");
        assertEq(ret, abi.encode(vd), "control: canonical calldata validates");
        vm.revertToState(snap);
    }

    function _wordAt(bytes memory data, uint256 at) private pure returns (uint256) {
        return uint256(_word(data, at));
    }

    function _patched(bytes memory data, uint256 at, uint256 v) private pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), v)
        }
    }

    // ================================================================================================ gas

    /// @notice Spec §7.2 and §7.3. Under any gas limit validateUserOp has exactly three outcomes: the
    /// validationData of the valid operation, 1 (an inner out-of-gas is caught when the gas left is enough), or a
    /// revert of its own frame with empty data. missing = 0 and a born account, so nothing else can move.
    function test_EMT_validate_gasLadder_threeOutcomes() public {
        BBirth memory b = _born(3, _k(1, 2, 3, 0), 0x6a6);
        uint40 vu = _vu();
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), pUoSig(b, 0, 1, vu, UOH));
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, UOH, 0));
        uint256[4] memory before = snapshotSlots(b.acct);
        vm.prank(ENTRYPOINT);
        uint256 g0 = gasleft();
        (bool ok0, bytes memory ret0) = b.acct.call(data);
        uint256 full = g0 - gasleft();
        assertTrue(ok0, "control: unbounded call");
        assertEq(ret0, abi.encode(_vd(vu)), "control: valid operation");

        uint256[3] memory seen;
        for (uint256 g = full * 2; g > 3000; g = g * 96 / 100) {
            vm.prank(ENTRYPOINT);
            (bool ok, bytes memory ret) = b.acct.call{gas: g}(data);
            if (!ok) {
                assertEq(ret.length, 0, string.concat("revert data under gas ", vm.toString(g)));
                seen[2]++;
            } else if (keccak256(ret) == keccak256(abi.encode(_vd(vu)))) {
                seen[0]++;
            } else {
                assertEq(ret, abi.encode(uint256(1)), string.concat("validationData under gas ", vm.toString(g)));
                seen[1]++;
            }
        }
        assertGt(seen[0], 0, "no gas limit validated");
        assertGt(seen[2], 0, "no gas limit exhausted the wrapper frame");
        assertSlotsUnchanged(b.acct, before);
        if (_cP256NativePresent()) return;
        // Software verification path: some limit leaves the inner call short and the wrapper able to answer.
        assertGt(seen[1], 0, "no gas limit showed an inner failure caught as 1");
        // An inner out-of-gas for certain: the software verifier loops until its gas is gone. Under a limit that
        // leaves the wrapper enough gas, the answer is 1 and not a revert.
        vm.etch(P256_SOFT_ADDR, hex"5b600056");
        vm.prank(ENTRYPOINT);
        (bool okLoop, bytes memory retLoop) = b.acct.call{gas: 3_000_000}(data);
        assertTrue(okLoop, "an inner out-of-gas surfaced as a revert of the wrapper");
        assertEq(retLoop, abi.encode(uint256(1)), "an inner out-of-gas was not normalized");
        assertSlotsUnchanged(b.acct, before);
    }
}
