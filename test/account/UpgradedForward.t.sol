// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Writing1271Module} from "../base/fixtures/Writing1271Module.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, UpgradedGuardModel, WrappedSignatureGuardModel, PortCall, Photo} from "./UpgradedKit.sol";

/// @dev Echoes the ABI result after checking the exact calldata and immediate caller.
contract RefusingPortModule {
    address private immutable EXPECTED_CALLER;
    bytes32 private immutable EXPECTED_CALLDATA;

    constructor(address caller, bytes memory data) {
        EXPECTED_CALLER = caller;
        EXPECTED_CALLDATA = keccak256(data);
    }

    error BadState();

    fallback(bytes calldata) external returns (bytes memory) {
        require(msg.sender == EXPECTED_CALLER && keccak256(msg.data) == EXPECTED_CALLDATA, "call changed");
        if (msg.sig == IGlauxAccount.isValidSignature.selector) return abi.encode(msg.sig);
        if (msg.sig == IGlauxAccount.validateUserOp.selector) return abi.encode(uint256(1));
        revert BadState();
    }
}

/// @dev A typed reader with the ABI of validateUserOp. It follows `op.callData` the way the account does before any
/// routing (v0.6.0: the length, then the first four bytes), so it reverts exactly when the account cannot read it.
contract UserOpCallDataReader {
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256) external pure returns (bool) {
        return op.callData.length >= 4 && bytes4(op.callData[:4]) == GlauxEncoder.EXEC4337;
    }
}

/// @dev Single-call batch and spend for the lock tests (§7.1, §7.2). The fixture admits one signed spend
/// at nonce zero. The test exercises the same bytes on the base account before installing this module.
contract NestedSpendModule {
    address private immutable ENTRYPOINT;
    bytes32 private immutable SPEND_HASH;
    uint256 private immutable SPEND_CALLS_AT;

    constructor(address entryPoint, bytes memory spend, uint256 callsLength) {
        ENTRYPOINT = entryPoint;
        SPEND_HASH = keccak256(spend);
        SPEND_CALLS_AT = spend.length - callsLength;
    }

    fallback() external {
        uint256 state = GlauxState.loadState();
        GlauxState.requireClear(state, G.LOCK);
        if (msg.sig == GlauxEncoder.EXEC4337) {
            require(msg.sender == ENTRYPOINT, "batch caller");
            _runOne(4 + 32 + 2);
            return;
        }
        require(msg.sig == GlauxEncoder.SPEND && keccak256(msg.data) == SPEND_HASH, "unexpected spend");
        require(GlauxState.nonceOf(state) == 0, "spend nonce");
        uint256 next = GlauxState.bumpNonce(state);
        GlauxState.storeState(next | G.LOCK);
        _runOne(SPEND_CALLS_AT);
        GlauxState.storeState(next);
    }

    function _runOne(uint256 p) private {
        require(GlauxCodec.u8(p, msg.data.length) == 1, "expected one call");
        GlauxCodec.Call memory item = GlauxCodec.readCall(p + 1, msg.data.length);
        require(item.end == msg.data.length, "call tail");
        (bool ok, bytes memory ret) =
            item.to.call{gas: item.minCallGas, value: item.value}(GlauxCodec.bytesAt(item.data, msg.data.length));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice In both upgraded modes, admitted compact and unknown calls reach the replacement core before base
/// parsing, with calldata, sender and value preserved. The EntryPoint gate covers both ERC-4337 ports.
/// ERC-1271 reaches the replacement core statically through CHECKS, which becomes its immediate caller.
/// Admitted frames propagate raw returndata. Invalid module records give port-specific closed answers.
/// @dev validateUserOp still applies the Solidity ABI head check before routing.
contract UpgradedForwardTest is UpgradedKit {
    bytes private constant OUT = hex"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";

    /// @dev The core that the closed-port checks expect behind the clone. A model test replaces it.
    address private closedCore = IMPL_ADDR;

    // ============================================================== the module is reached before the base guards

    /// @notice Spec §8.1 point 4: the compact selectors of spend, update-and-spend, configuration, publication and
    /// 4337 execution reach the module; the bytes after the selector are arbitrary, so a base parser would reject.
    function test_FWD_compactSpendFamily_reachTheModule_modePqOff() public {
        _compactFamily(false, _spendFamily());
    }

    function test_FWD_compactSpendFamily_reachTheModule_modePqOn() public {
        _compactFamily(true, _spendFamily());
    }

    /// @notice Spec §8.1 point 4 and point 4(d): the PQ selectors reach the module too.
    function test_FWD_compactPqFamily_reachTheModule_modePqOff() public {
        _compactFamily(false, _pqFamily());
    }

    function test_FWD_compactPqFamily_reachTheModule_modePqOn() public {
        _compactFamily(true, _pqFamily());
    }

    /// @notice Spec §8.1 point 4: validateUserOp from the EntryPoint reaches the module; the account issues no call
    /// of its own (no decoder self-call, no prefund) and returns the module's bytes.
    function test_FWD_validateUserOp_reachesTheModule_modePqOff() public {
        _singlePort(false, PORT_VALIDATE);
    }

    function test_FWD_validateUserOp_reachesTheModule_modePqOn() public {
        _singlePort(true, PORT_VALIDATE);
    }

    /// @notice The EntryPoint can forward execute4337 in both upgraded modes.
    function test_FWD_execute4337_entryPointForwarded_modePqOff() public {
        _singlePort(false, PORT_EXEC4337);
    }

    function test_FWD_execute4337_entryPointForwarded_modePqOn() public {
        _singlePort(true, PORT_EXEC4337);
    }

    /// @notice Spec §8.1 point 4 and §7.3: isValidSignature reaches the module by CALL at value zero and by
    /// STATICCALL.
    function test_FWD_isValidSignature_callAndStaticcall_reachTheModule_modePqOff() public {
        _isValidSignature(false);
    }

    function test_FWD_isValidSignature_callAndStaticcall_reachTheModule_modePqOn() public {
        _isValidSignature(true);
    }

    /// @notice Spec §5.9 and §8.1 point 3: non-empty calldata without a known selector, value zero, LOCK off, is
    /// forwarded with the original bytes, for lengths 1 to 3 as well.
    function test_FWD_unknownSelector_valueZero_reachesTheModule_modePqOff() public {
        _unknownForwarded(false);
    }

    function test_FWD_unknownSelector_valueZero_reachesTheModule_modePqOn() public {
        _unknownForwarded(true);
    }

    function test_FWD_foreignCaller_validateUserOp_returnsFailure_modePqOff() public {
        _foreignCaller(false, PORT_VALIDATE);
    }

    function test_FWD_foreignCaller_validateUserOp_returnsFailure_modePqOn() public {
        _foreignCaller(true, PORT_VALIDATE);
    }

    function test_FWD_foreignCaller_execute4337_revertsBadState_modePqOff() public {
        _foreignCaller(false, PORT_EXEC4337);
    }

    function test_FWD_foreignCaller_execute4337_revertsBadState_modePqOn() public {
        _foreignCaller(true, PORT_EXEC4337);
    }

    function _foreignCaller(bool modePq, uint8 port) private {
        address acct = upgradedAccount(modePq);
        PortCall memory pc = port == PORT_VALIDATE ? validateCall(acct, PREFUND) : portCall(acct, port);
        pc.from = CALLER;
        address module = address(new RefusingPortModule(pc.from, pc.data));
        installModule(acct, module, 2);
        bool isVal = port == PORT_VALIDATE;
        _closedPort(acct, pc, false, isVal, isVal ? abi.encode(uint256(1)) : errBadState(), "foreign caller");
    }

    function test_FWD_isValidSignature_callContext_noStateChange_modePqOff() public {
        _signatureCall(false);
    }

    function test_FWD_isValidSignature_callContext_noStateChange_modePqOn() public {
        _signatureCall(true);
    }

    function _signatureCall(bool modePq) private {
        StateWordPlan memory silent;
        silent.out = abi.encode(MAGIC_WORD);
        (address acct, address module) = _account(modePq, silent);
        assertEq(_signatureEffects(acct, module, true), 0, "signature check had side effects");
    }

    function _signatureEffects(address acct, address module, bool relayed) private returns (uint256 effects) {
        PortCall memory pc = portCall(acct, PORT_1271);
        pc.from = CALLER;
        Photo memory before = photo(acct);
        uint256 balance = CALLER.balance;
        vm.recordLogs();
        Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, 0, false, abi.encode(MAGIC_WORD), "ERC-1271");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(delegateCalls(a), relayed ? 3 : 2);
        if (relayed) expectSignatureRelay(a, acct, pc.data, pc.from);
        if (countWrites(a, acct, true) != 0) effects |= 1;
        if (logs.length != 0) effects |= 2;
        if (_callsWithValue(a) != 0) effects |= 4;
        assertPhoto(acct, before, "ERC-1271");
        assertEq(CALLER.balance, balance, "caller balance");
    }

    /// @notice Confirm that SSTORE, LOG and value-carrying CALL fault in both upgraded modes.
    function test_FWD_effectfulSignature_faultsUnderCallAndStaticcall() public {
        for (uint256 mode; mode < 2; ++mode) {
            address acct = upgradedAccount(mode != 0);
            for (uint8 i; i < 3; ++i) {
                address module = address(new Writing1271Module(Writing1271Module.Effect(i)));
                installModule(acct, module, 1);
                expectStaticSignatureFault(acct, module, false, "ordinary signature call");
                expectStaticSignatureFault(acct, module, true, "static signature call");
            }
        }
    }

    function test_MODEL_signatureCall_detectsEachSideEffect() public {
        address acct = createCloneOf(address(new UpgradedGuardModel(GUARD_MASK, true)), nextWord());
        setWord(acct, ANCHORED | ROTATED | UPGRADED);
        vm.deal(acct, 1);
        StateWordPlan memory silent;
        silent.out = abi.encode(MAGIC_WORD);
        address reader = deployModule(silent);
        installModule(acct, reader, 1);
        assertEq(_signatureEffects(acct, reader, false), 0, "silent control");
        for (uint8 i; i < 3; ++i) {
            address module = address(new Writing1271Module(Writing1271Module.Effect(i)));
            installModule(acct, module, 1);
            assertEq(_signatureEffects(acct, module, false), uint256(1) << i, "missing or unrelated side effect");
        }
    }

    function test_FWD_receiptHooks_stayAtTheCore_modePqOff() public {
        _receiptHooks(false);
    }

    function test_FWD_receiptHooks_stayAtTheCore_modePqOn() public {
        _receiptHooks(true);
    }

    /// @notice A core that forwards the hook to the module fails the core-only check.
    function test_MODEL_receiptHook_rejectsAForwardToTheModule() public {
        address core = address(new UpgradedGuardModel(GUARD_MASK, true));
        address acct = createCloneOf(core, nextWord());
        setWord(acct, ANCHORED | UPGRADED);
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 2);
        bytes memory data = abi.encodeCall(IGlauxAccount.onERC721Received, (CALLER, RECIPIENT, 7, bytes("")));
        startDiff();
        (bool ok,) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok);
        assertEq(delegateCallsTo(a, module), 1, "the model did not forward the hook");
        (bool accepted,) = address(this).staticcall(abi.encodeCall(this.checkSingleCore, (a, core)));
        assertFalse(accepted, "a forwarded hook passed the core-only check");
    }

    function test_MODEL_receiptHook_rejectsFourByteMagic() public {
        bytes memory data = abi.encodeCall(IGlauxAccount.onERC721Received, (CALLER, RECIPIENT, 7, bytes("")));
        StateWordPlan memory shortReply;
        shortReply.out = abi.encodePacked(IGlauxAccount.onERC721Received.selector);
        address core = deployModule(shortReply);
        address acct = createCloneOf(core, nextWord());
        setWord(acct, ANCHORED | UPGRADED);
        startDiff();
        (bool ok, bytes memory ret) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        _assertSingleCore(a, core);
        assertTrue(ok);
        assertEq(ret, shortReply.out);
        assertFalse(_receiptReplyMatches(data, ret, false), "accepted unpadded magic");
    }

    function _receiptReplyMatches(bytes memory data, bytes memory ret, bool tokensReceived)
        private
        pure
        returns (bool)
    {
        bytes memory expected = tokensReceived ? bytes("") : abi.encode(bytes4(data));
        return keccak256(ret) == keccak256(expected);
    }

    function _receiptHooks(bool modePq) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        bytes[4] memory data;
        data[0] = abi.encodeCall(IGlauxAccount.onERC721Received, (CALLER, RECIPIENT, 7, hex"1234"));
        data[1] = abi.encodeCall(IGlauxAccount.onERC1155Received, (CALLER, RECIPIENT, 7, 2, hex"56"));
        uint256[] memory ids = new uint256[](1);
        ids[0] = 7;
        data[2] = abi.encodeCall(IGlauxAccount.onERC1155BatchReceived, (CALLER, RECIPIENT, ids, ids, hex"78"));
        data[3] = abi.encodeCall(IGlauxAccount.tokensReceived, (CALLER, RECIPIENT, acct, 2, hex"12", hex"34"));
        for (uint256 i; i < data.length; ++i) {
            for (uint256 value; value <= 1; ++value) {
                Photo memory before = photo(acct);
                vm.recordLogs();
                startDiff();
                (bool ok, bytes memory ret) = acct.call{value: value}(data[i]);
                Vm.AccountAccess[] memory a = stopDiff();
                Vm.Log[] memory logs = vm.getRecordedLogs();
                assertEq(ok, i < 3 || value == 0, "hook value rule");
                if (ok) assertTrue(_receiptReplyMatches(data[i], ret, i == 3), "hook return bytes");
                _assertSingleCore(a, IMPL_ADDR);
                assertEq(delegateCallsTo(a, module), 0);
                _assertNoStorageWrites(a);
                if (ok) assertNoLogs(logs);
                if (ok) before.balance += value;
                assertPhoto(acct, before, "receipt");
            }
        }
    }

    function test_FWD_unknownDuringNativeSpend_readsOnlyLockedState() public {
        _lockedSpend(false);
    }

    function test_FWD_execute4337_nestedNativeSpend_takesAndReleasesLock() public {
        _lockedSpend(true);
    }

    function _lockedSpend(bool batch) private {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 1, 0], 0x510);
        bornAccount(b);
        vm.deal(b.acct, 1);
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(address(this), 1, 500_000, abi.encodeCall(this.probeLockedSpend, ()));
        bytes memory spend = spendCalldata(b, 0, uint40(block.timestamp + 1 days), calls);

        bytes memory data = spend;
        if (batch) {
            calls[0] = ECall(b.acct, 0, 1_500_000, spend);
            data = GlauxEncoder.opExec4337(b.c, 0, calls);
        }
        uint256 entry = stateOf(b.acct);
        uint256 balance = address(this).balance;
        startDiff();
        if (batch) vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "outer operation reverted");
        assertEq(ret, bytes(""));
        assertEq(slotWrites(a, b.acct, STATE_SLOT), 2, "only the spend takes and releases LOCK");
        assertEq(stateOf(b.acct), entry + 1, "batch must preserve the spend nonce");
        assertEq(address(this).balance, balance + 1, "spend payment");
    }

    /// @dev The paid target tries an unknown selector and a second native spend during the first spend.
    function probeLockedSpend() external payable {
        require(msg.value == 1, "missing spend payment");
        uint256 state = IGlauxAccount(msg.sender).state();
        assertTrue(state & LOCK != 0, "spend has not taken LOCK");
        assertEq(uint40(state), 1, "nonce during spend");

        vm.record();
        (bytes32[] memory beforeReads, bytes32[] memory beforeWrites) = vm.accesses(msg.sender);
        (bool ok, bytes memory ret) = msg.sender.call(abi.encodePacked(UNKNOWN_SEL));
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(msg.sender);
        assertFalse(ok);
        assertEq(ret, errNoModule());
        assertEq(reads.length, beforeReads.length + 1, "unknown callback must read only STATE_SLOT");
        assertEq(reads[beforeReads.length], bytes32(STATE_SLOT));
        assertEq(writes.length, beforeWrites.length);

        (ok, ret) = msg.sender.call(abi.encodePacked(SEL_SPEND));
        assertFalse(ok);
        assertEq(ret, errBadState());
    }

    function test_FWD_nestedHandleOps_underLock_refusesValidation_modePqOff() public {
        _nestedHandleOps(false);
    }

    function test_FWD_nestedHandleOps_underLock_refusesValidation_modePqOn() public {
        _nestedHandleOps(true);
    }

    function _nestedHandleOps(bool modePq) private {
        address acct = upgradedAccount(modePq);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = flowUserOp(acct);
        bytes memory handleOps = abi.encodeCall(IEntryPoint.handleOps, (ops, payable(COINBASE)));
        StateWordPlan memory p;
        p.tempXor = LOCK;
        p.callTarget = ENTRYPOINT;
        p.callData = handleOps;
        p.capture = true;
        p.writeFinal = true;
        p.finalAnd = type(uint256).max;
        address module = deployModule(p);
        installModule(acct, module, 1);
        Photo memory before = photo(acct);
        bytes memory reason = abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), "AA24 signature error");
        startDiff();
        (bool ok, bytes memory ret) = acct.call(abi.encodePacked(SEL_SPEND, handleOps));
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "outer call");
        assertEq(ret, abi.encode(false, reason), "nested handleOps outcome");
        // Under LOCK, core rejects validateUserOp directly with 1 without forwarding to the module.
        assertEq(delegateCallsTo(a, module), 1, "only outer call delegates");
        assertEq(slotWrites(a, acct, STATE_SLOT), 2, "take and release LOCK");
        assertPhoto(acct, before, "nested validation");
    }

    // ============================================================ validateUserOp: head rule and malformed fields

    /// @notice An admitted ABI head preserves malformed inner fields for the module when the EntryPoint calls and
    /// the account can read `op.callData`. The caller gate returns word 1 before any field is read. From v0.6.0 the
    /// EntryPoint path reads the length and the first four bytes of callData before routing (SEL_EXEC4337 is native
    /// only when UPGRADED is off), so a head whose callData reference cannot be followed reverts for the EntryPoint
    /// before the module gate, with or without an admissible module. The other malformed fields (initCode,
    /// paymasterAndData and the signature, which only the native path reads) still reach the module untouched.
    /// ABI head failures revert before either gate.
    function test_FWD_validateUserOp_headRule_malformedFields_foreignCaller_modePqOff() public {
        _validateHeadAndFields(false);
    }

    function test_FWD_validateUserOp_headRule_malformedFields_foreignCaller_modePqOn() public {
        _validateHeadAndFields(true);
    }

    function _validateHeadAndFields(bool modePq) private {
        address acct = upgradedAccount(modePq);
        bytes memory canonical = validateCall(acct, PREFUND).data;
        assertEq(_word(canonical, 4), 0x60, "canonical offset of the user operation");
        bytes[] memory admitted = _admittedHeads(canonical);

        // The compiler's own reading of callData, in the account's order: it decides which heads the EntryPoint can
        // get past the first field read of validateUserOp.
        bool[] memory readable = _readableHeads(admitted);

        // Foreign caller is rejected by core with word 1 before forwarding (even with an admissible module).
        address good = deployModule(conformantPlan(OUT));
        installModule(acct, good, 2);
        for (uint256 i = 0; i < admitted.length; i++) {
            _closedPort(acct, PortCall(CALLER, admitted[i]), false, true, abi.encode(uint256(1)), "foreign caller");
        }

        // The EntryPoint reaches the same module with each admitted head and the original inner bytes, unless its
        // callData cannot be read: then the call reverts before the module is looked up.
        _entryPointWithModule(acct, admitted, readable);

        // Inadmissible modules: EntryPoint gets word 1 with no forward, when callData can be read.
        for (uint256 kind = 0; kind < 4; kind++) {
            _entryPointWithoutModule(acct, good, _installInvalid(acct, good, kind), admitted, readable);
        }

        // The head is refused: revert before the body for both callers, with and without an admissible module.
        bytes[] memory refused = _refusedHeads(canonical);
        for (uint256 round = 0; round < 2; round++) {
            if (round == 0) installModule(acct, good, 2);
            else _installInvalid(acct, good, 0);
            for (uint256 i = 0; i < refused.length; i++) {
                _expectHeadRefused(acct, good, CALLER, refused[i]);
                _expectHeadRefused(acct, good, ENTRYPOINT, refused[i]);
            }
        }
    }

    /// @dev Whether `op.callData` of each head can be followed. At least one head must be readable and one not.
    function _readableHeads(bytes[] memory heads) private returns (bool[] memory readable) {
        UserOpCallDataReader reader = new UserOpCallDataReader();
        readable = new bool[](heads.length);
        uint256 count;
        for (uint256 i = 0; i < heads.length; i++) {
            (readable[i],) = address(reader).staticcall(heads[i]);
            if (readable[i]) count++;
        }
        assertGt(count, 0, "test: no admitted head has readable callData");
        assertLt(count, heads.length, "test: every admitted head has readable callData");
    }

    function _entryPointWithModule(address acct, bytes[] memory heads, bool[] memory readable) private {
        for (uint256 i = 0; i < heads.length; i++) {
            address refusing = address(new RefusingPortModule(ENTRYPOINT, heads[i]));
            installModule(acct, refusing, 2);
            if (readable[i]) {
                expectPropagated(
                    acct, refusing, PortCall(ENTRYPOINT, heads[i]), 0, false, abi.encode(uint256(1)), "admitted head"
                );
            } else {
                _expectHeadRefused(acct, refusing, ENTRYPOINT, heads[i]);
            }
        }
    }

    function _entryPointWithoutModule(
        address acct,
        address good,
        string memory tag,
        bytes[] memory heads,
        bool[] memory readable
    ) private {
        for (uint256 i = 0; i < heads.length; i++) {
            if (readable[i]) {
                _closedPort(acct, PortCall(ENTRYPOINT, heads[i]), false, true, abi.encode(uint256(1)), tag);
            } else {
                _expectHeadRefused(acct, good, ENTRYPOINT, heads[i]);
            }
        }
    }

    /// @dev validateUserOp calldata that passes the head rule (length at least 100, offset t of the user operation
    /// at most 2^64 - 1, 4 + t + 288 within the calldata) and is malformed inside: each of the four offsets of
    /// the dynamic fields beyond the calldata, at 2^64, with the top bit set, and at the maximum; the length of
    /// the signature at 2^64; t at zero, over the outer head; t unaligned after a gap of one byte; t at the last
    /// position that the rule admits.
    function _admittedHeads(bytes memory canonical) private pure returns (bytes[] memory out) {
        // Words of the user operation that hold the offsets of initCode, callData, paymasterAndData, signature.
        uint256[4] memory fields = [uint256(2), 3, 7, 8];
        uint256[5] memory values =
            [canonical.length, uint256(1) << 64, uint256(1) << 255, (uint256(1) << 255) + 32, type(uint256).max];
        out = new bytes[](20 + 4);
        uint256 tuple = 4 + 0x60;
        for (uint256 f = 0; f < 4; f++) {
            for (uint256 v = 0; v < 5; v++) {
                out[f * 5 + v] = _withWord(canonical, tuple + 32 * fields[f], values[v]);
            }
        }
        uint256 signatureLength = tuple + _word(canonical, tuple + 32 * 8);
        out[20] = _withWord(canonical, signatureLength, uint256(1) << 64);
        out[21] = _withWord(canonical, 4, 0);
        bytes memory shifted = new bytes(canonical.length + 1);
        for (uint256 i = 0; i < canonical.length; i++) {
            shifted[i < 100 ? i : i + 1] = canonical[i];
        }
        out[22] = _withWord(shifted, 4, 0x61);
        out[23] = _withWord(canonical, 4, canonical.length - 292);
    }

    /// @dev validateUserOp calldata that the head rule refuses: t at 2^64, with the top bit set and at the maximum;
    /// 4 + t + 288 one byte beyond the calldata; fewer than 100 bytes (99, 36, 35 and the selector alone).
    function _refusedHeads(bytes memory canonical) private pure returns (bytes[] memory out) {
        out = new bytes[](8);
        out[0] = _withWord(canonical, 4, uint256(1) << 64);
        out[1] = _withWord(canonical, 4, uint256(1) << 255);
        out[2] = _withWord(canonical, 4, type(uint256).max);
        out[3] = _withWord(canonical, 4, canonical.length - 291);
        out[4] = GlauxEncoder.prefix(canonical, 99);
        out[5] = GlauxEncoder.prefix(canonical, 36);
        out[6] = GlauxEncoder.prefix(canonical, 35);
        out[7] = GlauxEncoder.prefix(canonical, 4);
    }

    function _expectHeadRefused(address acct, address module, address from, bytes memory data) private {
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, PortCall(from, data), 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok) _logObserved("refused head", ok, ret);
        assertFalse(ok, "a refused head did not revert");
        assertEq(delegateCallsTo(a, module), 0, "refused head: the module was reached");
        _assertSingleCore(a, IMPL_ADDR);
        assertEq(_callsIssuedByAccount(a, acct), 0, "refused head: child call");
        _assertNoStorageWrites(a);
        assertEq(_callsWithValue(a), 0, "refused head: payment");
        assertPhoto(acct, before, "refused head");
    }

    /// @dev The 32-byte word of `data` at byte `at`.
    function _word(bytes memory data, uint256 at) private pure returns (uint256 value) {
        require(at + 32 <= data.length, "_word: out of range");
        assembly ("memory-safe") {
            value := mload(add(add(data, 0x20), at))
        }
    }

    /// @dev A copy of `data` with the 32-byte word at byte `at` replaced.
    function _withWord(bytes memory data, uint256 at, uint256 value) private pure returns (bytes memory out) {
        require(at + 32 <= data.length, "_withWord: out of range");
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), at), value)
        }
    }

    // ================================================================================== returndata, byte for byte

    /// @notice Spec §5.10: at a passed comparison the account propagates RETURN byte for byte: empty, short,
    /// unaligned and long data, on every port.
    function test_FWD_returndata_verbatim_everyPort_modePqOff() public {
        _verbatim(false, false);
    }

    function test_FWD_returndata_verbatim_everyPort_modePqOn() public {
        _verbatim(true, false);
    }

    /// @notice Spec §5.10 and §7.10: a REVERT of the module is propagated byte for byte too.
    function test_FWD_moduleRevert_verbatim_everyPort_modePqOff() public {
        _verbatim(false, true);
    }

    function test_FWD_moduleRevert_verbatim_everyPort_modePqOn() public {
        _verbatim(true, true);
    }

    /// @notice Payable forwards credit the clone and preserve msg.value on the replacement core.
    function test_FWD_value_onPayablePorts_creditedAndForwarded_modePqOff() public {
        _valueForwarded(false);
    }

    function test_FWD_value_onPayablePorts_creditedAndForwarded_modePqOn() public {
        _valueForwarded(true);
    }

    // ================================================================================== the module reverts

    /// @notice Mutable frames propagate revert bytes and roll back writes. The signature frame faults at SSTORE.
    function test_FWD_moduleRevertsAfterWrites_rollback_childBytes_modePqOff() public {
        _revertAfterWrites(false, 1);
    }

    function test_FWD_moduleRevertsAfterWrites_rollback_childBytes_modePqOn() public {
        _revertAfterWrites(true, 1);
    }

    /// @notice Reverting after taking LOCK restores the entry word, so the mutable frame preserves the revert bytes.
    function test_FWD_moduleTurnsLockOnThenReverts_childBytes_notBadState_modePqOff() public {
        _revertAfterWrites(false, LOCK);
    }

    function test_FWD_moduleTurnsLockOnThenReverts_childBytes_notBadState_modePqOn() public {
        _revertAfterWrites(true, LOCK);
    }

    // ================================================================================== module not admissible

    /// @notice Spec §5.10 and §8.1 point 3: on the unknown branch an absent module, a module without code (both a
    /// never-touched address and an existing empty account whose code hash would match) or a code hash that
    /// differs is NoModule(), with no DELEGATECALL beyond the clone's.
    function test_FWD_moduleInvalid_unknownSelector_NoModule_modePqOff() public {
        _invalidUnknown(false);
    }

    function test_FWD_moduleInvalid_unknownSelector_NoModule_modePqOn() public {
        _invalidUnknown(true);
    }

    /// @notice Spec §8.1 requires an exact negative answer from the core for each known port.
    function test_FWD_moduleInvalid_knownPorts_failClosed_modePqOff() public {
        _invalidKnown(false);
    }

    function test_FWD_moduleInvalid_knownPorts_failClosed_modePqOn() public {
        _invalidKnown(true);
    }

    // ================================================================================== unknown branch, §5.9 kept

    /// @notice Spec §5.9, §5.10 and §8.1 point 3: with value, the unknown branch applies the same rule as at value
    /// zero, for lengths 1 to 3 as well. Both upgraded modes forward value with LOCK clear, and refuse with
    /// NoModule() before reading the module record under LOCK.
    function test_FWD_unknown_valuePositive_forwardedWithValue_NoModuleUnderLock_modePqOff() public {
        _unknownWithValue(false);
    }

    function test_FWD_unknown_valuePositive_forwardedWithValue_NoModuleUnderLock_modePqOn() public {
        _unknownWithValue(true);
    }

    /// @notice Spec §5.9, §7.10 and §8.1 point 3: at value zero under LOCK the unknown branch is NoModule() before
    /// any read of the module slots, for lengths 1 to 3 as well.
    function test_FWD_unknown_valueZero_underLock_NoModule_noModuleSlotRead_modePqOff() public {
        _unknownUnderLock(false);
    }

    function test_FWD_unknown_valueZero_underLock_NoModule_noModuleSlotRead_modePqOn() public {
        _unknownUnderLock(true);
    }

    /// @notice Spec §5.10 (value): isValidSignature rejects value, so a CALL with value reverts by construction, with
    /// no forward and no effect, on an updated account too.
    function test_FWD_isValidSignature_valuePositive_revertsByConstruction_modePqOff() public {
        _signatureWithValue(false);
    }

    function test_FWD_isValidSignature_valuePositive_revertsByConstruction_modePqOn() public {
        _signatureWithValue(true);
    }

    // ================================================================================== UPGRADED off

    /// @notice On a classical account, ordinary operations leave the module record unread.
    /// Valid spend, 4337 execution, 4337 validation and ERC-1271 check on a born account.
    function test_FWD_bitOff_validOperations_readNoModuleSlot() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 1, 0], 0xB17);
        bornAccount(b);
        vm.deal(b.acct, 1 ether);
        uint40 validUntil = uint40(block.timestamp + 1 days);
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, 7, 100_000, "");

        _bitOffSpend(b, validUntil, cs);
        _bitOffExecute(b, cs);
        _bitOffValidate(b, validUntil, cs);
        _bitOffErc1271(b, validUntil);
    }

    function _bitOffSpend(BBirth memory b, uint40 validUntil, ECall[] memory cs) private {
        (bool ok, bytes memory ret) = _quietCall(b.acct, address(this), spendCalldata(b, 0, validUntil, cs));
        assertTrue(ok, "spend failed");
        assertEq(ret.length, 0, "spend returndata");
        assertEq(RECIPIENT.balance, 7, "spend did not run");
    }

    function _bitOffExecute(BBirth memory b, ECall[] memory cs) private {
        (bool ok,) = _quietCall(b.acct, ENTRYPOINT, GlauxEncoder.opExec4337(b.c, 0, cs));
        assertTrue(ok, "execute4337 failed");
        assertEq(RECIPIENT.balance, 14, "execute4337 did not run");
    }

    function _bitOffValidate(BBirth memory b, uint40 validUntil, ECall[] memory cs) private {
        bytes32 userOpHash = keccak256("glaux.test.upgraded.userOpHash");
        PackedUserOperation memory op;
        op.sender = b.acct;
        op.callData = GlauxEncoder.opExec4337(b.c, 0, cs);
        op.signature = sigPrefix(b, 0, 1, validUntil, userOpVote(b.acct, userOpHash, validUntil));
        (bool ok, bytes memory ret) =
            _quietCall(b.acct, ENTRYPOINT, abi.encodeCall(IGlauxAccount.validateUserOp, (op, userOpHash, 0)));
        assertTrue(ok, "validateUserOp reverted");
        assertEq(ret, abi.encode(uint256(validUntil) << 160), "validationData");
    }

    function _bitOffErc1271(BBirth memory b, uint40 validUntil) private {
        bytes32 hash = keccak256("glaux.test.upgraded.message");
        bytes memory sig = sigPrefix(b, 0, 2, validUntil, messageVote(b.acct, block.chainid, hash, validUntil));
        bytes memory data = abi.encodeCall(IGlauxAccount.isValidSignature, (hash, sig));
        for (uint256 i; i < 2; ++i) {
            vm.recordLogs();
            startDiff();
            (bool ok, bytes memory ret) = i == 0 ? b.acct.staticcall(data) : b.acct.call(data);
            Vm.AccountAccess[] memory a = stopDiff();
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertTrue(ok, "isValidSignature reverted");
            assertEq(ret, abi.encode(MAGIC_WORD), "ERC-1271 answer");
            assertGt(storageAccesses(a, b.acct), 0, "missing account storage trace");
            assertEq(moduleSlotAccesses(a, b.acct), 0);
            _assertNoStorageWrites(a);
            assertNoLogs(logs);
        }
        _assertSignatureRejectsValue(b.acct, data);
    }

    /// @notice Spec §8.1 point 3 (v0.6.0): with UPGRADED off the compact selectors, SEL_EXEC4337 included, and
    /// validateUserOp whose callData starts with SEL_EXEC4337 stay native, whatever their bodies: the module record
    /// is never read. The three open ports (unknown selector, ERC-1271 once the native check failed, validateUserOp
    /// with other callData) read the module record of an anchored account only to find that no module is
    /// admissible, and under LOCK the unknown selector and validateUserOp do not read it at all.
    function test_FWD_bitOff_rejectedOperations_readNoModuleSlot() public {
        (address acct,) = reachableAnchoredClone();
        bytes4[5] memory sels = [SEL_SPEND, SEL_UPDATE_SPEND, SEL_CONFIG, SEL_PUBLISH, SEL_INIT];
        for (uint256 i = 0; i < sels.length; i++) {
            _quietCall(acct, address(this), abi.encodePacked(sels[i], randBytes(90)));
        }
        _quietCall(acct, ENTRYPOINT, abi.encodePacked(SEL_EXEC4337, randBytes(40)));

        // validateUserOp(SEL_EXEC4337 || body) enters the native decoder: answer 1, no module slot, no prefund.
        PackedUserOperation memory op = anyUserOp(acct);
        op.callData = abi.encodePacked(SEL_EXEC4337, randBytes(40));
        (bool ok, bytes memory ret) = _quietCall(
            acct, ENTRYPOINT, abi.encodeCall(IGlauxAccount.validateUserOp, (op, nextWord(), 0))
        );
        assertTrue(ok, "a wrapper reverted on admitted ABI input");
        assertEq(ret, abi.encode(uint256(1)), "native validation of a malformed operation");

        _optInPortsReadTheRecord(acct);

        // Under LOCK the unknown selector and validateUserOp stop at the state word.
        setWord(acct, stateOf(acct) | LOCK);
        PortCall memory unknown = portCall(acct, PORT_UNKNOWN);
        (ok, ret) = _quietCall(acct, unknown.from, unknown.data);
        assertFalse(ok, "unknown selector under LOCK");
        assertEq(ret, errNoModule(), "unknown selector under LOCK");
        PortCall memory validate = validateCall(acct, 0);
        (ok, ret) = _quietCall(acct, validate.from, validate.data);
        assertTrue(ok, "validateUserOp under LOCK reverted");
        assertEq(ret, abi.encode(uint256(1)), "validateUserOp under LOCK");
    }

    /// @dev On an anchored, unlocked account with UPGRADED and MODE_PQ clear and no module installed, the three open
    /// ports ask `_forwardIfAdmissible`: both module words are read, no module runs, and the answers are the closed
    /// ones of the core (v0.6.0 pre-MIGRA opt-in).
    function _optInPortsReadTheRecord(address acct) private {
        PortCall[] memory pcs = new PortCall[](3);
        pcs[0] = validateCall(acct, 0);
        pcs[1] = portCall(acct, PORT_1271);
        pcs[2] = portCall(acct, PORT_UNKNOWN);
        bytes[3] memory expected = [abi.encode(uint256(1)), abi.encode(NOT_MAGIC_WORD), errNoModule()];
        for (uint256 i = 0; i < pcs.length; i++) {
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pcs[i], 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(ok, i != 2, "opt-in port: outcome");
            assertEq(ret, expected[i], "opt-in port: closed answer");
            assertGt(moduleSlotAccesses(a, acct), 0, "opt-in port: the module record was not read");
            assertEq(_callsWithValue(a), 0, "opt-in port: payment");
            _assertNoStorageWrites(a);
        }
    }

    // ================================================================================================== runners

    function _spendFamily() private pure returns (bytes4[] memory s) {
        s = new bytes4[](6);
        s[0] = SEL_SPEND;
        s[1] = SEL_UPDATE_SPEND;
        s[2] = SEL_CONFIG;
        s[3] = SEL_PUBLISH;
        s[4] = SEL_EXEC4337;
        s[5] = SEL_INIT;
    }

    function _pqFamily() private pure returns (bytes4[] memory s) {
        s = new bytes4[](4);
        s[0] = SEL_PQ_CERT;
        s[1] = SEL_MIGRA;
        s[2] = SEL_PQ_SPEND;
        s[3] = SEL_PQ_MODULE;
    }

    function _account(bool modePq, StateWordPlan memory p) private returns (address acct, address module) {
        acct = upgradedAccount(modePq);
        module = deployModule(p);
        installModule(acct, module, 2);
    }

    function _compactFamily(bool modePq, bytes4[] memory sels) private {
        address acct = upgradedAccount(modePq);
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 2);
        for (uint256 i = 0; i < sels.length; i++) {
            address from = sels[i] == SEL_EXEC4337 ? ENTRYPOINT : address(this);
            PortCall memory pc = PortCall(from, abi.encodePacked(sels[i], randBytes(60 + i)));
            _expectReached(acct, module, pc, 0, "upgraded compact selector");
        }
    }

    function _singlePort(bool modePq, uint8 port) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        _expectReached(acct, module, portCall(acct, port), 0, portName(port));
    }

    function _isValidSignature(bool modePq) private {
        address acct = upgradedAccount(modePq);
        PortCall memory pc = portCall(acct, PORT_1271);
        pc.from = CALLER;
        // v0.6.0: the relay re-enters the account with the calldata followed by the 20 bytes of the original sender.
        address module = address(new RefusingPortModule(CHECKS_ADDR, abi.encodePacked(pc.data, pc.from)));
        installModule(acct, module, 2);
        Photo memory before = photo(acct);
        vm.recordLogs();
        Vm.AccountAccess[] memory a =
            expectPropagated(acct, module, pc, 0, false, abi.encode(MAGIC_WORD), "isValidSignature by CALL");
        assertNoLogs(vm.getRecordedLogs());
        expectCoreDelegations(a, 2, 0, "isValidSignature by CALL");
        expectSignatureRelay(a, acct, pc.data, pc.from);
        assertEq(delegateCalls(a), 3, "two implementation delegations and one module delegation");
        assertPhoto(acct, before, "isValidSignature by CALL");

        // A second read-only module supplies the negative answer to the outer STATICCALL.
        StateWordPlan memory silent;
        silent.out = abi.encode(NOT_MAGIC_WORD);
        address quiet = deployModule(silent);
        installModule(acct, quiet, 3);
        before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = staticRaw(acct, pc.data);
        a = stopDiff();
        if (!ok || keccak256(ret) != keccak256(abi.encode(NOT_MAGIC_WORD))) _logObserved("STATICCALL", ok, ret);
        assertTrue(ok, "isValidSignature by STATICCALL reverted");
        assertEq(ret, abi.encode(NOT_MAGIC_WORD), "isValidSignature by STATICCALL: not the module's bytes");
        assertEq(delegateCallsTo(a, quiet), 1, "isValidSignature by STATICCALL: module not reached once");
        expectCoreDelegations(a, 2, 0, "isValidSignature by STATICCALL");
        // The STATICCALL is made by this contract, whatever `pc.from` says.
        expectSignatureRelay(a, acct, pc.data, address(this));
        assertEq(delegateCalls(a), 3, "two implementation delegations and one module delegation");
        assertPhoto(acct, before, "isValidSignature by STATICCALL");
    }

    function _unknownForwarded(bool modePq) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        bytes[] memory cds = _unknownCalldatas();
        for (uint256 i = 0; i < cds.length; i++) {
            _expectReached(
                acct, module, PortCall(address(this), cds[i]), 0, string.concat("length ", vm.toString(cds[i].length))
            );
        }
    }

    function _verbatim(bool modePq, bool reverts) private {
        address acct = upgradedAccount(modePq);
        uint256[7] memory lens = [uint256(0), 1, 31, 32, 33, 96, 1000];
        for (uint256 i = 0; i < lens.length; i++) {
            StateWordPlan memory p;
            p.out = randBytes(lens[i]);
            p.exitRevert = reverts;
            address module = deployModule(p);
            installModule(acct, module, 2);
            Photo memory before = photo(acct);
            for (uint8 port = 0; port < PORT_COUNT; port++) {
                string memory tag = string.concat(portName(port), ", ", vm.toString(lens[i]), " bytes");
                PortCall memory pc = portCall(acct, port);
                Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, 0, reverts, p.out, tag);
                if (port == PORT_1271) {
                    expectSignatureRelay(a, acct, pc.data, pc.from);
                    expectCoreDelegations(a, 2, 0, tag);
                }
                assertPhoto(acct, before, tag);
            }
        }
    }

    function _valueForwarded(bool modePq) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        uint256[2] memory values = [uint256(3), 1 ether];
        PortCall[] memory pcs = new PortCall[](4);
        pcs[0] = portCall(acct, PORT_VALIDATE);
        pcs[1] = portCall(acct, PORT_EXEC4337);
        pcs[2] = portCall(acct, PORT_UNKNOWN);
        pcs[3] = portCall(acct, PORT_COMPACT);
        for (uint256 k = 0; k < pcs.length; k++) {
            string memory tag = string.concat("port ", vm.toString(k), " + value");
            for (uint256 v = 0; v < values.length; v++) {
                _expectReached(acct, module, pcs[k], values[v], tag);
            }
        }
    }

    function _revertAfterWrites(bool modePq, uint256 flip) private {
        StateWordPlan memory p = flipPlan(flip, OUT);
        p.log = false;
        p.exitRevert = true;
        (address acct, address module) = _account(modePq, p);
        for (uint8 port = 0; port < PORT_COUNT; port++) {
            if (port == PORT_1271) {
                expectStaticSignatureFault(acct, module, false, portName(port));
                continue;
            }
            Photo memory before = photo(acct);
            Vm.AccountAccess[] memory a =
                expectPropagated(acct, module, portCall(acct, port), 0, true, OUT, portName(port));
            assertEq(writesByCode(a, module, acct, STATE_SLOT), 1, "the module's state write is not in the trace");
            assertEq(writesByCode(a, module, acct, SIDE_SLOT), 1, "the module's scratch write is not in the trace");
            assertPhoto(acct, before, portName(port));
        }
    }

    /// @dev Installs, in turn, the four module pairs that the account must not forward to. `good` holds real code.
    function _installInvalid(address acct, address good, uint256 kind) private returns (string memory name) {
        if (kind == 0) {
            vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(2) << 160));
            vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(0));
            return "no module";
        }
        if (kind == 1) {
            // A never-touched address: EXTCODEHASH is 0, and so is the expected hash. Only the code-length check
            // stops the forward.
            vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(0xD00D)) | (uint256(2) << 160)));
            vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(0));
            return "address never touched";
        }
        if (kind == 2) {
            // An existing account without code: EXTCODEHASH is keccak256(""), and so is the expected hash.
            address empty = address(uint160(0xD00F));
            vm.deal(empty, 1);
            vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(empty)) | (uint256(2) << 160)));
            vm.store(acct, bytes32(MODULE_HASH_SLOT), keccak256(""));
            return "existing account without code";
        }
        installModule(acct, good, 2);
        vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(uint256(good.codehash) ^ 1));
        return "code hash differs";
    }

    function _invalidUnknown(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address good = deployModule(conformantPlan(OUT));
        bytes[] memory cds = _unknownCalldatas();
        for (uint256 kind = 0; kind < 4; kind++) {
            string memory name = _installInvalid(acct, good, kind);
            for (uint256 i = 0; i < cds.length; i++) {
                Photo memory before = photo(acct);
                startDiff();
                (bool ok, bytes memory ret) = callRaw(acct, 0, cds[i]);
                Vm.AccountAccess[] memory a = stopDiff();
                if (ok || keccak256(ret) != keccak256(errNoModule())) _logObserved(name, ok, ret);
                assertFalse(ok, string.concat(name, ": forwarded"));
                assertEq(ret, errNoModule(), string.concat(name, ": revert data is not NoModule()"));
                assertEq(delegateCalls(a), 1, string.concat(name, ": a DELEGATECALL beyond the clone's"));
                assertPhoto(acct, before, name);
            }
        }
    }

    function _invalidKnown(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address good = deployModule(conformantPlan(OUT));
        for (uint256 kind; kind < 4; ++kind) {
            string memory tag = _installInvalid(acct, good, kind);
            _closedPort(acct, PortCall(ENTRYPOINT, abi.encodePacked(SEL_EXEC4337)), false, false, errNoModule(), tag);
            _closedPort(acct, portCall(acct, PORT_COMPACT), false, false, errNoModule(), tag);
            _closedPort(
                acct,
                PortCall(ENTRYPOINT, abi.encodePacked(SEL_EXEC4337, randBytes(10))),
                false,
                false,
                errNoModule(),
                tag
            );
            _closedPort(
                acct,
                PortCall(ENTRYPOINT, abi.encodePacked(UNKNOWN_SEL, randBytes(10))),
                false,
                false,
                errNoModule(),
                tag
            );
            _closedPort(acct, validateCall(acct, PREFUND), false, true, abi.encode(uint256(1)), tag);
            PortCall memory signature = portCall(acct, PORT_1271);
            _closedPort(acct, signature, false, true, abi.encode(NOT_MAGIC_WORD), tag);
            _closedPort(acct, signature, true, true, abi.encode(NOT_MAGIC_WORD), tag);
        }
    }

    function _closedPort(
        address acct,
        PortCall memory pc,
        bool useStatic,
        bool success,
        bytes memory expected,
        string memory tag
    ) private {
        Photo memory before = photo(acct);
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = useStatic ? staticRaw(acct, pc.data) : send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(ok, success, tag);
        assertEq(ret, expected, tag);
        if (ok) assertNoLogsFrom(logs, acct);
        // v0.6.0: admissibility is decided before the signature relay is asked, so a refused module answers every
        // known port from one frame of the core: one delegation, no call of the account, no round-trip through the
        // checks contract (ERC-1271 included).
        _assertSingleCore(a, closedCore);
        assertEq(_callsIssuedByAccount(a, acct), 0, "unexpected child call");
        if (pc.from == CALLER) assertEq(moduleSlotAccesses(a, acct), 0, "foreign caller read the module");
        _assertNoStorageWrites(a);
        assertEq(_callsWithValue(a), 0, "unexpected payment");
        assertPhoto(acct, before, tag);
    }

    function _assertNoStorageWrites(Vm.AccountAccess[] memory a) private pure {
        for (uint256 i; i < a.length; ++i) {
            for (uint256 j; j < a[i].storageAccesses.length; ++j) {
                assertFalse(a[i].storageAccesses[j].isWrite, "unexpected storage write");
            }
        }
    }

    function _assertSingleCore(Vm.AccountAccess[] memory a, address core) private pure {
        assertEq(delegateCalls(a), 1, "delegation count");
        assertEq(delegateCallsTo(a, core), 1, "clone target");
    }

    /// @notice The closed-port checks pass on the reference model: a compact selector, validateUserOp with a prefund
    /// asked, and isValidSignature by CALL and by STATICCALL. The test below rejects the wrapped mutant.
    function test_MODEL_closedPorts_passOnTheReferenceModel() public {
        address core = address(new UpgradedGuardModel(GUARD_MASK, true));
        address acct = createCloneOf(core, nextWord());
        setWord(acct, ANCHORED | UPGRADED);
        vm.deal(acct, 1 ether);
        closedCore = core;
        _closedPort(acct, PortCall(address(this), abi.encodePacked(SEL_SPEND)), false, false, errNoModule(), "model");
        _closedPort(acct, validateCall(acct, PREFUND), false, true, abi.encode(uint256(1)), "model");
        PortCall memory signature = portCall(acct, PORT_1271);
        _closedPort(acct, signature, false, true, abi.encode(NOT_MAGIC_WORD), "model");
        _closedPort(acct, signature, true, true, abi.encode(NOT_MAGIC_WORD), "model");
    }

    function test_MODEL_closedSignature_rejectsAnExtraWrapperDelegation() public {
        address direct = address(new UpgradedGuardModel(GUARD_MASK, true));
        address wrapped = address(new WrappedSignatureGuardModel(GUARD_MASK));
        for (uint256 i; i < 2; ++i) {
            address core = i == 0 ? direct : wrapped;
            address acct = createCloneOf(core, nextWord());
            setWord(acct, ANCHORED | UPGRADED);
            PortCall memory pc = portCall(acct, PORT_1271);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pc, 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertTrue(ok);
            assertEq(ret, abi.encode(NOT_MAGIC_WORD));
            if (i == 0) {
                _assertSingleCore(a, core);
            } else {
                assertEq(delegateCalls(a), 2);
                assertEq(delegateCallsTo(a, core), 2);
                (bool accepted,) = address(this).staticcall(abi.encodeCall(this.checkSingleCore, (a, core)));
                assertFalse(accepted, "extra wrapper crossed the clone");
            }
        }
    }

    function checkSingleCore(Vm.AccountAccess[] calldata accesses, address core) external pure {
        _assertSingleCore(accesses, core);
    }

    function _unknownWithValue(bool modePq) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        bytes[] memory cds = _unknownCalldatas();
        uint256[2] memory values = [uint256(1), 1 ether];
        for (uint256 lock = 0; lock < 2; lock++) {
            if (lock == 1) setWord(acct, stateOf(acct) | LOCK);
            for (uint256 i = 0; i < cds.length; i++) {
                string memory tag = string.concat(lock == 1 ? "LOCK on, " : "LOCK off, ", vm.toString(cds[i].length));
                if (lock == 0) {
                    _expectReached(acct, module, PortCall(address(this), cds[i]), values[i % 2], tag);
                    continue;
                }
                Photo memory before = photo(acct);
                vm.recordLogs();
                startDiff();
                (bool ok, bytes memory ret) = callRaw(acct, values[i % 2], cds[i]);
                Vm.AccountAccess[] memory a = stopDiff();
                if (ok || keccak256(ret) != keccak256(errNoModule())) _logObserved(tag, ok, ret);
                assertFalse(ok, string.concat(tag, ": value accepted without a module"));
                assertEq(ret, errNoModule(), string.concat(tag, ": revert data is not NoModule()"));
                assertEq(vm.getRecordedLogs().length, 0, string.concat(tag, ": a log"));
                assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": a module slot was read"));
                assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": forwarded"));
                assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
                assertPhoto(acct, before, tag);
            }
        }
    }

    function _unknownUnderLock(bool modePq) private {
        (address acct, address module) = _account(modePq, conformantPlan(OUT));
        setWord(acct, stateOf(acct) | LOCK);
        bytes[] memory cds = _unknownCalldatas();
        for (uint256 i = 0; i < cds.length; i++) {
            string memory tag = string.concat("length ", vm.toString(cds[i].length));
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = callRaw(acct, 0, cds[i]);
            Vm.AccountAccess[] memory a = stopDiff();
            if (ok || keccak256(ret) != keccak256(errNoModule())) _logObserved(tag, ok, ret);
            assertFalse(ok, string.concat(tag, ": accepted under LOCK"));
            assertEq(ret, errNoModule(), string.concat(tag, ": revert data is not NoModule()"));
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": a module slot was read"));
            assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": forwarded"));
            assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
            assertPhoto(acct, before, tag);
        }
    }

    function _signatureWithValue(bool modePq) private {
        (address acct,) = _account(modePq, conformantPlan(abi.encode(MAGIC_WORD)));
        _assertSignatureRejectsValue(acct, portCall(acct, PORT_1271).data);
    }

    /// @dev The value check precedes the first body SLOAD. A state() call in the same recording
    /// provides a positive control for storage accesses under the clone's delegation (spec §5.10).
    function _assertSignatureRejectsValue(address acct, bytes memory data) private {
        Photo memory before = photo(acct);
        startDiff();
        uint256 mark = vm.getStorageAccesses().length;
        (bool ok, bytes memory ret) = callRaw(acct, 1, data);
        uint256 end = vm.getStorageAccesses().length;
        uint256 state = IGlauxAccount(acct).state();
        Vm.StorageAccess[] memory accesses = vm.getStorageAccesses();
        Vm.AccountAccess[] memory a = stopDiff();

        assertFalse(ok, "ERC-1271 accepted value");
        assertEq(ret, bytes(""));
        assertEq(accesses.length, end + 1, "missing state() control");
        assertEq(accesses[end].account, acct);
        assertEq(accesses[end].slot, bytes32(STATE_SLOT));
        assertFalse(accesses[end].isWrite);
        assertEq(state, before.slots[0]);
        assertEq(end, mark, "positive value reached the function body");
        assertEq(delegateCalls(a), 2);
        assertEq(delegateCallsTo(a, IMPL_ADDR), 2, "clone targets for signature and control");
        assertPhoto(acct, before, "signature with value");
    }

    // ================================================================================================ assertions

    /// @dev The port reached the module before any base guard: the module's bytes come back, the module saw the
    /// original calldata, caller and value, there is one forward beyond the clone's, the account issued no call of
    /// its own, and nothing changed but the credit of the value.
    function _expectReached(address acct, address module, PortCall memory pc, uint256 value, string memory tag)
        private
    {
        Photo memory before = photo(acct);
        vm.recordLogs();
        Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, value, false, OUT, tag);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(
            reachedLogs(logs, acct, keccak256(pc.data), pc.from, value),
            1,
            string.concat(tag, ": the module did not see the original calldata, caller and value")
        );
        assertEq(logs.length, 1, string.concat(tag, ": a log beyond the module's"));
        assertEq(delegateCalls(a), 2, string.concat(tag, ": forwards beyond clone -> implementation -> module"));
        assertEq(_callsIssuedByAccount(a, acct), 0, string.concat(tag, ": the account issued a call of its own"));
        before.balance += value;
        if (pc.from == ENTRYPOINT) before.entryPointBalance -= value;
        assertPhoto(acct, before, tag);
    }

    /// @dev CALL and STATICCALL frames issued from the account's context. Inside the clone's DELEGATECALL the
    /// recorder attributes them to the account.
    function _callsIssuedByAccount(Vm.AccountAccess[] memory a, address acct) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            VmSafe.AccountAccessKind k = a[i].kind;
            if (k != VmSafe.AccountAccessKind.Call && k != VmSafe.AccountAccessKind.StaticCall) continue;
            if (a[i].accessor == acct || a[i].accessor == IMPL_ADDR) n++;
        }
    }

    /// @dev CALL frames below the outermost one that carry value.
    function _callsWithValue(Vm.AccountAccess[] memory a) private pure returns (uint256 n) {
        for (uint256 i = 1; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Call && a[i].value != 0) n++;
        }
    }

    /// @dev Calls the account with UPGRADED off and requires that no module slot is touched.
    function _quietCall(address acct, address from, bytes memory data) private returns (bool ok, bytes memory ret) {
        startDiff();
        if (from != address(this)) vm.prank(from);
        (ok, ret) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(moduleSlotAccesses(a, acct), 0, "a base port touched a module slot with UPGRADED off");
    }

    // ==================================================================================================== inputs

    /// @dev Non-empty calldata without a known selector: 1, 2 and 3 bytes (prefixes of the kit's unknown selector
    /// and of SEL_SPEND), the bare unknown selector, and the unknown selector with a tail.
    function _unknownCalldatas() private returns (bytes[] memory cds) {
        cds = new bytes[](8);
        bytes memory u = abi.encodePacked(UNKNOWN_SEL);
        bytes memory k = abi.encodePacked(SEL_SPEND);
        cds[0] = abi.encodePacked(u[0]);
        cds[1] = abi.encodePacked(u[0], u[1]);
        cds[2] = abi.encodePacked(u[0], u[1], u[2]);
        cds[3] = abi.encodePacked(k[0]);
        cds[4] = abi.encodePacked(k[0], k[1]);
        cds[5] = abi.encodePacked(k[0], k[1], k[2]);
        cds[6] = u;
        cds[7] = abi.encodePacked(UNKNOWN_SEL, randBytes(33));
    }
}
