// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";
import {GlauxEncoder, GlauxRef, ECall} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";

/// @notice factory creation, the factory format of GlauxEntry through the real EntryPoint v0.7 chain runtime (spec 5.8, lines
/// 1230-1238 and 1337-1338; spec 11.1, lines 2875-2880): initCode = GlauxEntry || c || birthLen || BirthSegment with no
/// tail creates the sender ANCHORED before validation; with a tail the creation of the sender fails (FailedOp AA1x,
/// exact code NOT VERIFIED by the spec, recorded only); initCode on an existing clone is AA10.
/// @dev Gas fees are zero: the tests prove EVM execution, without making a claim about mempool admission.
/// The signed handleOps path also checks execution effects and the EntryPoint success event.
contract GlauxEntryFactoryTest is BirthKit {
    uint128 private constant VERIFICATION_GAS = 3_000_000;
    uint128 private constant CALL_GAS = 400_000;
    /// @dev Signed budget of every CALL in these operations. The account refuses a CALL with BadState unless the gas
    /// left before it covers its overhead B plus m + floor((m - 1) / 63) = 25_396 for m = 25_000. The 4337 operation
    /// sends value to RECIPIENT, which has no balance and no code, so B is the new-account overhead 250_000 (not
    /// 39_456): about 275k in all, and CALL_GAS = 400_000 leaves the 4337 execution frame room for parsing and the
    /// commitment check. A plain value transfer to an EOA needs no gas beyond the stipend, so any positive m proves
    /// the same execution.
    uint32 private constant MIN_CALL_GAS = 25_000;
    string private constant AA10 = "AA10 sender already constructed";
    uint256 private constant FACTORY_FUNDS = 1 ether;
    uint256 private constant EXEC_VALUE = 11 wei;
    uint256 private constant NATIVE_VALUE = 7 wei;
    bytes32 private constant USEROP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");

    struct FBefore {
        uint256[4] slots;
        uint256[9] balances;
        uint64 nickNonce;
        uint64 accountNonce;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
        vm.etch(ERC1820_REGISTRY, hex"00");
        vm.label(ENTRY_ADDR, "GlauxEntry");
        vm.label(ERC1820_REGISTRY, "ERC1820Registry");
    }

    // =========================================================================================================
    // Positive: no tail
    // =========================================================================================================

    /// factory creation positive (spec 11.1, line 2875; spec 5.8, line 1231): EntryPoint.getSenderAddress runs SenderCreator on
    /// the initCode without tail and reports exactly the CREATE2 account of c, for n = 4 and n = 3.
    function test_F26_getSenderAddress_noTail_reportsSender() public {
        for (uint256 k = 0; k < 2; k++) {
            BBirth memory b = k == 0 ? _birthAll4(1) : _birth3(2);
            (bool ok, bytes memory ret) =
                callRaw(ENTRYPOINT, 0, abi.encodeWithSelector(IEntryPoint.getSenderAddress.selector, _initCode(b, "")));
            assertFalse(ok, "getSenderAddress must revert");
            assertEq(ret, abi.encodeWithSelector(IEntryPoint.SenderAddressResult.selector, b.acct), "sender");
            // getSenderAddress always reverts: nothing remains.
            assertEq(b.acct.code.length, 0, "account left by getSenderAddress");
        }
    }

    /// factory creation positive (spec 5.8, lines 1231 and 1337): SenderCreator.createSender, called as EntryPoint calls it,
    /// returns the account, created and ANCHORED with withCommitment(ANCHORED, c) (spec 5.4, line 1035).
    function test_F26_senderCreator_noTail_createsAnchoredSender() public {
        BBirth memory b = _birthAll4(3);
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) =
            callRaw(SENDER_CREATOR, 0, abi.encodeWithSelector(SEL_CREATE_SENDER, _initCode(b, "")));
        assertTrue(ok, "createSender reverted");
        assertEq(abi.decode(ret, (address)), b.acct, "createSender returned another sender");
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "clone runtime");
        assertEq(stateOf(b.acct), _bornState(b.c), "STATE_SLOT after birth");
        assertEq(pqRootOf(b.acct), bytes32(0), "PQ_ROOT_SLOT after birth with m = 0");
    }

    /// factory creation (spec §11.1, line 2875; §7.2, lines 1753-1757, 1812-1820): a signature on the REAL UserOp hash
    /// passes validation and execution after factory birth, for n = 3 and n = 4. A successful handleOps alone is
    /// insufficient: require UserOperationEvent(success=true), the transfer and the consumed EntryPoint nonce.
    function test_F26_handleOps_noTail_bornBeforeValidation() public {
        for (uint256 k = 0; k < 2; k++) {
            BBirth memory b = k == 0 ? _birth3(4) : _birth4(5);
            vm.deal(b.acct, FACTORY_FUNDS);
            _assertSuccessfulUserOp(b);
        }
    }

    /// @notice factory creation (spec §11.1, lines 2875-2879): an authorized SEL_SPEND tail prevents factory creation;
    /// its transfer and native nonce roll back. The identical Entry calldata succeeds natively (entry forwarding).
    function test_F26_handleOps_validSpendTail_rollsBack_nativeSucceeds() public {
        BBirth memory b = _birth3(40);
        bytes memory tail = _spendTail(b);
        _authorizedTailFailsFactory(b, tail, _bornState(b.c) + 1);
        uint256 recipientBefore = RECIPIENT.balance;
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, tail));
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "native clone runtime");
        assertEq(stateOf(b.acct), _bornState(b.c) + 1, "native spend nonce/state");
        assertEq(pqRootOf(b.acct), bytes32(0), "native spend PQ root");
        assertEq(b.acct.balance, FACTORY_FUNDS - NATIVE_VALUE, "native spend account balance");
        assertEq(RECIPIENT.balance, recipientBefore + NATIVE_VALUE, "native spend transfer");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 0, "native spend consumed a 4337 nonce");
    }

    /// @notice factory creation (spec §11.1, lines 2875-2879; §7.4, lines 1929-1945): an authorized REMOVE tail rolls
    /// back through EntryPoint. Identical native Entry calldata commits n=3, the new salt and updateNonce=1.
    function test_F26_handleOps_validConfigTail_rollsBack_nativeSucceeds() public {
        BBirth memory b = _birth4(41);
        (bytes memory tail, bytes32 nextConfig) = _configTail(b);
        uint256 nextState = withCommitment(_bornState(b.c) + (uint256(1) << 40), nextConfig);
        _authorizedTailFailsFactory(b, tail, nextState);
        uint256 recipientBefore = RECIPIENT.balance;
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, tail));
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "native clone runtime");
        assertEq(stateOf(b.acct), nextState, "native configuration/update nonce");
        assertEq(pqRootOf(b.acct), bytes32(0), "native config PQ root");
        assertEq(b.acct.balance, FACTORY_FUNDS, "native config account balance");
        assertEq(RECIPIENT.balance, recipientBefore, "native config transferred value");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 0, "native config consumed a 4337 nonce");
    }

    // =========================================================================================================
    // Negative: initCode with a tail (accountCallData after BirthSegment)
    // =========================================================================================================

    /// factory creation negative (spec 5.8, lines 1236-1238; spec 11.1, lines 2876-2879): one tail per class (1 byte, unknown
    /// selector, ABI views state() and supportsInterface(), a reception hook): handleOps fails on the creation of the
    /// sender with a FailedOp whose code starts with AA1 (AA13/AA14 expected, NOT VERIFIED: the code is recorded, not
    /// fixed); no clone, state, event or balance changes.
    function test_F26_handleOps_withTail_senderCreationFails() public {
        bytes[5] memory tails = [
            bytes(hex"01"),
            bytes(hex"deadbeef01"),
            abi.encodeWithSelector(SEL_STATE),
            abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, IID_ERC165),
            abi.encodeWithSelector(SEL_ON_ERC721_RECEIVED, CALLER, CALLER, uint256(1), bytes(""))
        ];
        for (uint256 k = 0; k < tails.length; k++) {
            BBirth memory b = k % 2 == 0 ? _birth4(10 + k) : _birth3(10 + k);
            PackedUserOperation memory op = _op(b.acct, _initCode(b, tails[k]));
            uint256 originBefore = ORIGIN.balance;
            uint256 beneficiaryBefore = COINBASE.balance;
            uint256[4] memory before = snapshotSlots(b.acct);
            uint256 accountBefore = b.acct.balance;
            uint256 entryBefore = ENTRY_ADDR.balance;
            uint256 epBefore = ENTRYPOINT.balance;

            vm.recordLogs();
            (bool ok, bytes memory ret) = _handleOps(op);
            // Spec §5.8, line 1329; §11.1, lines 2878-2879: LOGs in a reverted frame do not persist.
            // Foundry 1.7.1 retains attempted LOGs here; their absence needs a failed transaction receipt.
            vm.getRecordedLogs();

            assertFalse(ok, "handleOps accepted an initCode with a tail");
            (bool isFailedOp, string memory reason) = _failedOpReason(ret);
            assertTrue(isFailedOp, "not a FailedOp");
            console.log("factory creation tail class", k, "observed FailedOp:", reason);
            assertTrue(_startsWith(reason, "AA1"), "not a sender-creation failure");
            _assertAbsent(b.acct);
            assertSlotsUnchanged(b.acct, before);
            assertEq(b.acct.balance, accountBefore, "account balance changed");
            assertEq(ENTRY_ADDR.balance, entryBefore, "Entry balance changed");
            assertEq(ENTRYPOINT.balance, epBefore, "EntryPoint balance changed");
            assertEq(ORIGIN.balance, originBefore, "origin balance changed");
            assertEq(COINBASE.balance, beneficiaryBefore, "beneficiary balance changed");
        }
    }

    /// factory creation negative through getSenderAddress: with a tail the reported sender is never the account of c.
    function test_F26_getSenderAddress_withTail_notTheSender() public {
        BBirth memory b = _birth4(20);
        bytes[3] memory tails = [
            bytes(hex"01"),
            abi.encodeWithSelector(SEL_STATE),
            abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, IID_ERC165)
        ];
        bytes memory positive = abi.encodeWithSelector(IEntryPoint.SenderAddressResult.selector, b.acct);
        for (uint256 k = 0; k < tails.length; k++) {
            bytes memory data = abi.encodeWithSelector(IEntryPoint.getSenderAddress.selector, _initCode(b, tails[k]));
            (bool ok, bytes memory ret) = callRaw(ENTRYPOINT, 0, data);
            assertFalse(ok, "getSenderAddress must revert");
            assertTrue(keccak256(ret) != keccak256(positive), "a tail reported the sender");
            _assertAbsent(b.acct);
        }
    }

    /// factory creation (spec 11.1, line 2879; spec 5.8, line 1236): the same calldata through the native path follows entry forwarding:
    /// GlauxEntry returns the account's returndata (state()), not abi.encode(acct), and the account is born.
    function test_F26_sameCalldataNative_followsF22() public {
        BBirth memory b = _birth3(21);
        bytes memory tail = abi.encodeWithSelector(SEL_STATE);
        bytes memory initCode = _initCode(b, tail);
        // The calldata the factory would receive: initCode without its first 20 bytes.
        bytes memory factoryData = entryCalldata(b.c, b.segment, tail);
        assertEq(keccak256(initCode), keccak256(abi.encodePacked(ENTRY_ADDR, factoryData)), "precondition");
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, factoryData);
        (, bytes memory direct) = staticRaw(b.acct, tail);
        assertEq(ret, direct, "returndata is not the account's");
        assertEq(stateOf(b.acct), _bornState(b.c), "STATE_SLOT after the native birth");
    }

    // =========================================================================================================
    // AA10: the clone already exists (spec 5.8, line 1338)
    // =========================================================================================================

    /// Spec 5.8, line 1338: on a clone created earlier through Nick (state 0), a non-empty initCode fails with
    /// FailedOp(0, "AA10 sender already constructed"); the clone is unchanged.
    function test_F26_existingUninitializedClone_AA10() public {
        BBirth memory b = _birth4(30);
        createClone(b.c);
        uint256[4] memory before = snapshotSlots(b.acct);
        (bool ok, bytes memory ret) = _handleOps(_op(b.acct, _initCode(b, "")));
        assertFalse(ok, "handleOps accepted initCode on an existing clone");
        assertEq(ret, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), AA10), "FailedOp");
        assertSlotsUnchanged(b.acct, before);
    }

    /// Spec 5.8, lines 1338 and 1347: on an account already born through GlauxEntry the same initCode is AA10.
    function test_F26_bornAccount_AA10() public {
        BBirth memory b = _birth3(31);
        bornAccount(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        (bool ok, bytes memory ret) = _handleOps(_op(b.acct, _initCode(b, "")));
        assertFalse(ok, "handleOps accepted initCode on a born account");
        assertEq(ret, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), AA10), "FailedOp");
        assertSlotsUnchanged(b.acct, before);
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev n = 4, one place per kind 1-4: the positives that cover every kind (a P-256 backend is needed).
    function _birthAll4(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(4, [uint8(1), 2, 3, 4], seed);
    }

    /// @dev n = 4 and n = 3 with secp256k1 kinds only: properties of the factory format that do not depend on kinds.
    function _birth4(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(4, [uint8(3), 4, 3, 4], seed);
    }

    function _birth3(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(3, [uint8(4), 3, 4, 1], seed);
    }

    /// @dev withCommitment(ANCHORED, c) (spec 5.4, line 1035).
    function _bornState(bytes32 c) private pure returns (uint256) {
        return ANCHORED | ROTATED | ((uint256(c) >> 64) << 64);
    }

    function _assertAbsent(address acct) private view {
        assertEq(acct.code.length, 0, "account code present");
        assertEq(stateOf(acct), 0, "STATE_SLOT written");
        assertEq(pqRootOf(acct), bytes32(0), "PQ_ROOT_SLOT written");
    }

    /// @dev initCode = GlauxEntry || c || birthLen || BirthSegment || tail (spec 5.8, lines 1227 and 1230-1231).
    function _initCode(BBirth memory b, bytes memory tail) private pure returns (bytes memory) {
        return abi.encodePacked(ENTRY_ADDR, entryCalldata(b.c, b.segment, tail));
    }

    /// @dev A userOp with zero gas fees (no prefund), empty callData, paymasterAndData and signature.
    function _op(address sender, bytes memory initCode) private pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = 0;
        op.initCode = initCode;
        op.callData = "";
        op.accountGasLimits = bytes32((uint256(VERIFICATION_GAS) << 128) | uint256(CALL_GAS));
        op.preVerificationGas = 0;
        op.gasFees = bytes32(0);
        op.paymasterAndData = "";
        op.signature = "";
    }

    /// @dev handleOps with one op, sent by an EOA (msg.sender = tx.origin = ORIGIN), beneficiary COINBASE.
    function _handleOps(PackedUserOperation memory op) private returns (bool ok, bytes memory ret) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(ORIGIN, ORIGIN);
        (ok, ret) = ENTRYPOINT.call(abi.encodeWithSelector(IEntryPoint.handleOps.selector, ops, payable(COINBASE)));
    }

    /// @dev The first CALL (reverted or not) from `from` to `to` whose data starts with `sel`.
    function _firstCall(Vm.AccountAccess[] memory a, address from, address to, bytes4 sel)
        private
        pure
        returns (bool found, uint256 at)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (
                a[i].kind == VmSafe.AccountAccessKind.Call && a[i].accessor == from && a[i].account == to
                    && a[i].data.length >= 4 && bytes4(a[i].data) == sel
            ) return (true, i);
        }
    }

    /// @dev The reason of FailedOp(uint256,string) or FailedOpWithRevert(uint256,string,bytes).
    function _failedOpReason(bytes memory ret) private pure returns (bool isFailedOp, string memory reason) {
        if (ret.length < 4) return (false, "");
        bytes4 sel = bytes4(ret);
        bytes memory body = new bytes(ret.length - 4);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = ret[i + 4];
        }
        if (sel == IEntryPoint.FailedOp.selector) {
            (, reason) = abi.decode(body, (uint256, string));
            return (true, reason);
        }
        if (sel == IEntryPoint.FailedOpWithRevert.selector) {
            (, reason,) = abi.decode(body, (uint256, string, bytes));
            return (true, reason);
        }
        return (false, "");
    }

    function _startsWith(string memory s, string memory p) private pure returns (bool) {
        bytes memory sb = bytes(s);
        bytes memory pb = bytes(p);
        if (sb.length < pb.length) return false;
        for (uint256 i = 0; i < pb.length; i++) {
            if (sb[i] != pb[i]) return false;
        }
        return true;
    }

    function _executionCalls() private pure returns (ECall[] memory calls) {
        calls = new ECall[](1);
        calls[0] = ECall({to: RECIPIENT, value: EXEC_VALUE, minCallGas: MIN_CALL_GAS, data: ""});
    }

    /// @dev Spec §5.7, line 1167: signature is excluded from the EntryPoint hash; initCode/callData are final.
    function _signedOp(BBirth memory b, bytes memory tail) private view returns (PackedUserOperation memory op) {
        op = _op(b.acct, _initCode(b, tail));
        op.callData = GlauxEncoder.opExec4337(b.c, 0, _executionCalls());
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        uint40 vu = uint40(block.timestamp + 1 days);
        op.signature = sigPrefix(b, 0, 1, vu, userOpVote(b.acct, h, vu));
        assertEq(IEntryPoint(ENTRYPOINT).getUserOpHash(op), h, "signature changed userOpHash");
    }

    function _assertSuccessfulUserOp(BBirth memory b) private {
        PackedUserOperation memory op = _signedOp(b, "");
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        uint256 recipientBefore = RECIPIENT.balance;
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = _handleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(ok, "signed factory UserOp reverted");
        assertEq(ret.length, 0, "handleOps returned data");
        _assertUserOpSuccess(logs, b.acct, h);
        _assertBirthValidateExecuteOrder(a, b.acct);
        assertNoAccess(a, ERC1820_REGISTRY);
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "factory clone runtime");
        assertEq(stateOf(b.acct), _bornState(b.c), "4337 execution changed native state/nonce");
        assertEq(pqRootOf(b.acct), bytes32(0), "factory PQ root");
        assertEq(b.acct.balance, FACTORY_FUNDS - EXEC_VALUE, "4337 transfer debit");
        assertEq(RECIPIENT.balance, recipientBefore + EXEC_VALUE, "4337 transfer credit");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 1, "EntryPoint nonce not consumed");
    }

    function _assertBirthValidateExecuteOrder(Vm.AccountAccess[] memory a, address acct) private pure {
        (bool initFound, uint256 initAt) = _firstCall(a, ENTRY_ADDR, acct, SEL_INIT);
        (bool validateFound, uint256 validateAt) = _firstCall(a, ENTRYPOINT, acct, SEL_VALIDATE_USEROP);
        (bool execFound, uint256 execAt) = _firstCall(a, ENTRYPOINT, acct, SEL_EXEC4337);
        assertTrue(initFound && validateFound && execFound, "missing birth/validation/execution CALL");
        assertLt(initAt, validateAt, "validation before birth");
        assertLt(validateAt, execAt, "execution before validation");
    }

    function _assertUserOpSuccess(Vm.Log[] memory logs, address acct, bytes32 h) private pure {
        uint256 found;
        for (uint256 j = 0; j < logs.length; j++) {
            Vm.Log memory log = logs[j];
            if (log.emitter != ENTRYPOINT || log.topics.length == 0 || log.topics[0] != USEROP_EVENT) continue;
            found++;
            assertEq(log.topics.length, 4, "UserOperationEvent topics");
            assertEq(log.topics[1], h, "UserOperationEvent hash");
            assertEq(log.topics[2], bytes32(uint256(uint160(acct))), "UserOperationEvent sender");
            assertEq(log.topics[3], bytes32(0), "UserOperationEvent paymaster");
            (uint256 nonce, bool success, uint256 cost, uint256 used) =
                abi.decode(log.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, 0, "UserOperationEvent nonce");
            assertTrue(success, "UserOp execution failed");
            assertEq(cost, 0, "nonzero gas charge with zero fees");
            assertGt(used, 0, "UserOperationEvent gas used");
        }
        assertEq(found, 1, "one UserOperationEvent required");
    }

    /// @dev Spec §7.1, lines 1703-1715: native nonce 0, signatures on the spending family, one value CALL.
    function _spendTail(BBirth memory b) private view returns (bytes memory) {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall({to: RECIPIENT, value: NATIVE_VALUE, minCallGas: MIN_CALL_GAS, data: ""});
        uint40 vu = uint40(block.timestamp + 1 days);
        VoteOp memory d = spendVote(b.acct, block.chainid, uint64(0), vu, GlauxRef.callsHash(calls));
        return bytes.concat(abi.encodePacked(SEL_SPEND), sigPrefix(b, 0, 1, vu, d), GlauxEncoder.calls(calls));
    }

    /// @dev Spec §7.4, lines 1911, 1925-1945: REMOVE has no candidate proof, subject zero, new updateNonce 1.
    function _configTail(BBirth memory b) private pure returns (bytes memory tail, bytes32 nextConfig) {
        bytes32 salt = keccak256("glaux.factory.remove.salt");
        VoteOp memory d = configVote(b.acct, uint16(1), uint8(3), uint8(3), bytes32(0), salt);
        bytes memory authorization = bytes.concat(curveOpeningOf(b, 0, 1), signVote(b, 0, d), signVote(b, 1, d));
        tail = abi.encodePacked(SEL_CONFIG, authorization, uint8(3), uint8(3), bytes32(0), bytes32(0), salt);
        nextConfig = GlauxRef.commitC(3, b.h.slotHashes, GlauxRef.commitX(bytes32(0), salt));
    }

    function _authorizedTailFailsFactory(BBirth memory b, bytes memory tail, uint256 tailState) private {
        vm.deal(b.acct, FACTORY_FUNDS);
        // Prove the corresponding no-tail operation, then restore its exact starting state before mutation.
        {
            uint256 checkpoint = vm.snapshotState();
            _assertSuccessfulUserOp(b);
            assertTrue(vm.revertToState(checkpoint), "cannot restore positive control");
        }
        _assertAbsent(b.acct);
        FBefore memory before;
        before.slots = snapshotSlots(b.acct);
        address[9] memory parties =
            [b.acct, ENTRY_ADDR, ENTRYPOINT, SENDER_CREATOR, NICK, ORIGIN, COINBASE, RECIPIENT, address(this)];
        for (uint256 j = 0; j < parties.length; j++) {
            before.balances[j] = parties[j].balance;
        }
        before.nickNonce = vm.getNonce(NICK);
        before.accountNonce = vm.getNonce(b.acct);
        // Hashing/signing is outside the observed EntryPoint execution.
        PackedUserOperation memory op = _signedOp(b, tail);
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = _handleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        // Foundry 1.7.1 retains attempted LOGs after rollback. Persistent-event absence needs a failed receipt.
        vm.getRecordedLogs();
        assertFalse(ok, "authorized tail accepted as factory initCode");
        _assertFactoryError(ret);
        _assertTailReached(a, b.acct, tail, tailState);
        _assertAbsent(b.acct);
        assertSlotsUnchanged(b.acct, before.slots);
        assertEq(vm.getNonce(NICK), before.nickNonce, "Nick nonce changed");
        assertEq(vm.getNonce(b.acct), before.accountNonce, "account EVM nonce changed");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 0, "4337 nonce changed");
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), 0, "EntryPoint deposit changed");
        for (uint256 j = 0; j < parties.length; j++) {
            assertEq(parties[j].balance, before.balances[j], "factory rollback: balance changed");
        }
        _assertStorageRollback(a);
    }

    function _assertFactoryError(bytes memory ret) private pure {
        assertEq(bytes4(ret), IEntryPoint.FailedOp.selector, "not the exact FailedOp selector");
        (bool failed, string memory reason) = _failedOpReason(ret);
        assertTrue(failed, "not a FailedOp");
        assertEq(ret, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), reason), "FailedOp encoding");
        // factory creation requires a creation failure and records the observed code; it does not fix AA13 versus AA14.
        assertTrue(
            keccak256(bytes(reason)) == keccak256("AA13 initCode failed or OOG")
                || keccak256(bytes(reason)) == keccak256("AA14 initCode must return sender"),
            "not a factory sender-creation failure"
        );
        console.log("factory creation authorized tail FailedOp:", reason);
    }

    function _assertTailReached(Vm.AccountAccess[] memory a, address acct, bytes memory tail, uint256 tailState)
        private
        pure
    {
        (bool found, uint256 at) = _firstCall(a, ENTRY_ADDR, acct, bytes4(tail));
        assertTrue(found, "factory failed before forwarding the authorized tail");
        assertEq(a[at].data, tail, "forwarded tail bytes");
        assertEq(a[at].value, 0, "forwarded tail value");
        (bool validated,) = _firstCall(a, ENTRYPOINT, acct, SEL_VALIDATE_USEROP);
        assertFalse(validated, "failure occurred after sender creation");
        bool written;
        for (uint256 j = 0; j < a.length; j++) {
            for (uint256 k = 0; k < a[j].storageAccesses.length; k++) {
                Vm.StorageAccess memory s = a[j].storageAccesses[k];
                if (s.account == acct && s.isWrite && s.slot == bytes32(STATE_SLOT) && uint256(s.newValue) == tailState)
                {
                    written = true;
                }
            }
        }
        assertTrue(written, "authorized tail did not reach its final state write");
    }

    /// @dev Compare every touched storage slot to its first pre-write value, including EntryPoint's own storage.
    function _assertStorageRollback(Vm.AccountAccess[] memory a) private view {
        for (uint256 i = 0; i < a.length; i++) {
            for (uint256 j = 0; j < a[i].storageAccesses.length; j++) {
                Vm.StorageAccess memory s = a[i].storageAccesses[j];
                if (!s.isWrite || _earlierWrite(a, i, j, s.account, s.slot)) continue;
                assertEq(vm.load(s.account, s.slot), s.previousValue, "factory rollback: storage changed");
            }
        }
    }

    function _earlierWrite(Vm.AccountAccess[] memory a, uint256 i, uint256 j, address acct, bytes32 slot)
        private
        pure
        returns (bool)
    {
        for (uint256 k = 0; k <= i; k++) {
            uint256 end = k == i ? j : a[k].storageAccesses.length;
            for (uint256 l = 0; l < end; l++) {
                Vm.StorageAccess memory s = a[k].storageAccesses[l];
                if (s.isWrite && s.account == acct && s.slot == slot) return true;
            }
        }
        return false;
    }
}
