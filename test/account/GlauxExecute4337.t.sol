// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxEncoder, ECall} from "../lib/GlauxEncoder.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";

/// @notice Row EXEC4337 called directly on the account (spec §7.2, lines 2010-2018): SEL_EXEC4337 ||
/// expectedConfig(32) || expectedUpdateNonce(2) || Calls. The caller guard, the state guard, exact consumption, the
/// update nonce and the commitment are checked in that order, each before any CALL of the batch; a failing CALL
/// propagates its revert data unchanged and undoes the whole batch.
/// @dev Each guard has a negative that isolates it from the other guards.
contract GlauxExecute4337Test is GlauxTestBase {
    uint256 private constant FUNDS = 1 ether;
    uint256 private constant SENT = 7 wei;
    /// @dev PUSH5 deadbeef01, MSTORE at 0, REVERT(27, 5): reverts with five bytes, not aligned to a word.
    bytes private constant REVERT_FIVE = hex"64deadbeef016000526005601bfd";
    /// @dev REVERT(0, 0): reverts with empty data.
    bytes private constant REVERT_EMPTY = hex"60006000fd";

    // ================================================================================================ positives

    /// @notice Step 6: a valid batch from the EntryPoint runs its CALL, returns empty and writes no slot, with value
    /// 0 and with a positive value, which is credited to the account.
    function test_EXEC_6_entryPoint_validBatch_executes_valueZeroAndPositive() public {
        for (uint256 v = 0; v < 2; v++) {
            (address acct, bytes32 c, uint16 un) = _anchored();
            uint256[4] memory slots = snapshotSlots(acct);
            uint256 recipientBefore = RECIPIENT.balance;
            uint256 value = v == 0 ? 0 : 3 wei;
            vm.deal(ENTRYPOINT, ENTRYPOINT.balance + value);
            vm.prank(ENTRYPOINT);
            (bool ok, bytes memory ret) = callRaw(acct, value, GlauxEncoder.opExec4337(c, un, _pay()));
            assertTrue(ok, "valid batch from the EntryPoint rejected");
            assertEq(ret.length, 0, "execute4337 returndata not empty");
            assertEq(RECIPIENT.balance, recipientBefore + SENT, "transfer of the batch");
            assertEq(acct.balance, FUNDS + value - SENT, "account balance");
            assertSlotsUnchanged(acct, slots);
        }
    }

    /// @notice Step 6 with count 0: success, nothing moves.
    function test_EXEC_6_entryPoint_emptyBatch_noEffect() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        uint256[4] memory slots = snapshotSlots(acct);
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(acct, 0, GlauxEncoder.opExec4337(c, un, new ECall[](0)));
        assertTrue(ok, "empty batch rejected");
        assertEq(ret.length, 0, "execute4337 returndata not empty");
        assertEq(acct.balance, FUNDS, "account balance");
        assertSlotsUnchanged(acct, slots);
    }

    // ============================================================================================ step 1: caller

    /// @notice Step 1: the same valid batch from any caller other than the EntryPoint is exactly BadState, with value
    /// 0 and > 0; the account itself and the SenderCreator of the EntryPoint are not the EntryPoint.
    function test_EXEC_1_notEntryPoint_badState() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        bytes memory data = GlauxEncoder.opExec4337(c, un, _pay());
        address[5] memory callers = [address(this), CALLER, ORIGIN, SENDER_CREATOR, acct];
        for (uint256 i = 0; i < callers.length; i++) {
            _rejected(callers[i], acct, 0, data, errBadState());
            _rejected(callers[i], acct, 1 wei, data, errBadState());
        }
    }

    // ============================================================================================= step 2: state

    /// @notice The EntryPoint gets BadState for a zero, locked or base PQ state. An unlocked upgraded clone
    /// without a core returns NoModule to the EntryPoint. Other callers still get BadState.
    function test_EXEC_2_notAnchoredOrFlagged_rejected() public {
        (address fresh, bytes32 salt) = freshClone();
        vm.deal(fresh, FUNDS);
        _rejected(ENTRYPOINT, fresh, 0, GlauxEncoder.opExec4337(salt, 0, _pay()), errBadState());

        uint256[3] memory flags = [LOCK, MODE_PQ, UPGRADED];
        for (uint256 i = 0; i < flags.length; i++) {
            (address acct, bytes32 c, uint16 un) = _anchored();
            orState(acct, flags[i]);
            bytes memory batch = GlauxEncoder.opExec4337(c, un, _pay());
            bytes memory expected = flags[i] == UPGRADED ? errNoModule() : errBadState();
            _rejected(ENTRYPOINT, acct, 0, batch, expected);
            _rejected(ENTRYPOINT, acct, 1 wei, batch, expected);
            if (flags[i] == UPGRADED) {
                _rejected(CALLER, acct, 0, batch, errBadState());
                _rejected(CALLER, acct, 1 wei, batch, errBadState());
            }
        }
    }

    /// @notice Steps 1 and 2 precede the grammar: a batch with one byte too many is BadState, not BadEncoding, from
    /// another caller and on a locked account.
    function test_EXEC_order_guardsBeforeGrammar_badState() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        bytes memory extra = abi.encodePacked(GlauxEncoder.opExec4337(c, un, _pay()), uint8(0));
        _rejected(CALLER, acct, 0, extra, errBadState());
        orState(acct, LOCK);
        _rejected(ENTRYPOINT, acct, 0, extra, errBadState());
    }

    // =========================================================================================== step 3: grammar

    /// @notice Step 3: every proper prefix of a valid operation, from the bare selector on, is BadEncoding.
    function test_EXEC_3_everyTruncation_badEncoding() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        bytes memory data = GlauxEncoder.opExec4337(c, un, _pay());
        for (uint256 len = 4; len < data.length; len++) {
            _rejected(ENTRYPOINT, acct, 0, GlauxEncoder.prefix(data, len), errBadEncoding());
        }
    }

    /// @notice Step 3: one byte after the last call, a count larger than the calls present, and the three
    /// non-canonical value encodings (vlen 1 for zero, a leading zero byte, vlen 33) are BadEncoding.
    function test_EXEC_3_trailingCountAndValueEncoding_badEncoding() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        bytes memory head = abi.encodePacked(SEL_EXEC4337, c, un);
        bytes memory one = GlauxEncoder.callBytes(_pay()[0]);
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(head, uint8(1), one, uint8(0)), errBadEncoding());
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(head, uint8(2), one), errBadEncoding());
        bytes memory zeroAsOneByte = abi.encodePacked(RECIPIENT, uint8(1), uint8(0), uint32(1_000_000), uint24(0));
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(head, uint8(1), zeroAsOneByte), errBadEncoding());
        bytes memory leadingZero = abi.encodePacked(RECIPIENT, uint8(2), uint16(SENT), uint32(1_000_000), uint24(0));
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(head, uint8(1), leadingZero), errBadEncoding());
        bytes memory tooLong =
            abi.encodePacked(RECIPIENT, uint8(33), bytes32(uint256(1) << 255), uint8(1), uint32(1_000_000), uint24(0));
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(head, uint8(1), tooLong), errBadEncoding());
    }

    /// @notice Step 3 precedes steps 4 and 5: a wrong update nonce or a foreign commitment with one byte too many is
    /// BadEncoding, not BadConfig.
    function test_EXEC_order_3before4and5_badEncoding() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        bytes memory wrongNonce = GlauxEncoder.opExec4337(c, _otherNonce(un), _pay());
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(wrongNonce, uint8(0)), errBadEncoding());
        bytes memory foreign = GlauxEncoder.opExec4337(_flip(c, 255), un, _pay());
        _rejected(ENTRYPOINT, acct, 0, abi.encodePacked(foreign, uint8(0)), errBadEncoding());
    }

    // ============================================================================ steps 4 and 5: nonce, commitment

    /// @notice Step 4: an expectedUpdateNonce that is not the one of the state word is BadConfig.
    function test_EXEC_4_wrongUpdateNonce_badConfig() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        _rejected(ENTRYPOINT, acct, 0, GlauxEncoder.opExec4337(c, _otherNonce(un), _pay()), errBadConfig());
    }

    /// @notice Step 5: an expectedConfig that differs from the stored commitment in its highest or in its lowest
    /// compared bit (bits 64 to 255 are stored) is BadConfig.
    function test_EXEC_5_commitmentNotHeld_badConfig() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        _rejected(ENTRYPOINT, acct, 0, GlauxEncoder.opExec4337(_flip(c, 255), un, _pay()), errBadConfig());
        _rejected(ENTRYPOINT, acct, 0, GlauxEncoder.opExec4337(_flip(c, 64), un, _pay()), errBadConfig());
    }

    // ================================================================================= step 6: a call that fails

    /// @notice Step 6: when the second CALL reverts, execute4337 reverts with exactly its revert data, unaligned or
    /// empty, and the transfer of the first CALL is undone.
    function test_EXEC_6_laterCallReverts_dataUnchanged_batchUndone() public {
        (address acct, bytes32 c, uint16 un) = _anchored();
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(RECIPIENT, SENT, 1_000_000, "");
        cs[1] = ECall(REVERTER, 0, 1_000_000, hex"01");
        bytes memory data = GlauxEncoder.opExec4337(c, un, cs);

        vm.etch(REVERTER, REVERT_FIVE);
        _rejectedWithTrace(ENTRYPOINT, acct, 0, data, hex"deadbeef01", true);
        vm.etch(REVERTER, REVERT_EMPTY);
        _rejectedWithTrace(ENTRYPOINT, acct, 0, data, "", true);
    }

    // ================================================================================================== helpers

    /// @dev A reachable anchored account with every flag off, funded, with its commitment and its update nonce.
    function _anchored() private returns (address acct, bytes32 c, uint16 updateNonce) {
        (acct, c) = reachableAnchoredClone();
        updateNonce = uint16(stateOf(acct) >> 40);
        vm.deal(acct, FUNDS);
    }

    /// @dev One transfer to an address without code, with three bytes of data.
    function _pay() private pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, SENT, 1_000_000, hex"c0ffee");
    }

    function _otherNonce(uint16 updateNonce) private pure returns (uint16) {
        return updateNonce == type(uint16).max ? updateNonce - 1 : updateNonce + 1;
    }

    function _flip(bytes32 c, uint256 bit) private pure returns (bytes32) {
        return bytes32(uint256(c) ^ (uint256(1) << bit));
    }

    /// @dev A guard rejects the operation before any CALL of the batch.
    function _rejected(address from, address acct, uint256 value, bytes memory data, bytes memory err) private {
        _rejectedWithTrace(from, acct, value, data, err, false);
    }

    function _rejectedWithTrace(
        address from,
        address acct,
        uint256 value,
        bytes memory data,
        bytes memory err,
        bool batchRan
    ) private {
        if (value != 0) vm.deal(from, from.balance + value);
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 recipientBefore = RECIPIENT.balance;
        startDiff();
        if (from != address(this)) vm.prank(from);
        (bool ok, bytes memory ret) = callRaw(acct, value, data);
        Vm.AccountAccess[] memory accesses = stopDiff();
        assertFalse(ok, "execute4337 accepted");
        assertEq(ret, err, "execute4337 revert data");
        _assertCallTrace(accesses, acct, batchRan);
        assertEq(acct.balance, acctBefore, "account balance changed by a rejected batch");
        assertEq(RECIPIENT.balance, recipientBefore, "a CALL of a rejected batch took effect");
        assertSlotsUnchanged(acct, slots);
    }

    function _assertCallTrace(Vm.AccountAccess[] memory accesses, address acct, bool batchRan) private pure {
        address[3] memory targets = [acct, RECIPIENT, REVERTER];
        uint256 expectedCount = batchRan ? 3 : 1;
        uint256 seen;
        for (uint256 i = 0; i < accesses.length; i++) {
            if (accesses[i].kind != VmSafe.AccountAccessKind.Call || accesses[i].account == address(vm)) continue;
            require(seen < expectedCount, "unexpected CALL in execute4337 trace");
            assertEq(accesses[i].account, targets[seen], "execute4337 CALL target or order");
            if (seen != 0) assertEq(accesses[i].value, seen == 1 ? SENT : 0, "execute4337 batch CALL value");
            seen++;
        }
        assertEq(seen, expectedCount, "execute4337 CALL count");
    }
}
