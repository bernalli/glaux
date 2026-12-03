// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {ConfigInitReserveBase} from "./ConfigInitReserve.t.sol";
import {Acct} from "../spend/CurveFixture.sol";
import {ReserveOp, ReserveOps} from "./InitReserveFixture.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {SEL_SPEND, SEL_CONFIG} from "../../src/lib/GlauxConstants.sol";

/// @notice The frame-shape oracle of the rejected configurations (`_rejectsReserveWith`, whose core part is
/// `CoreFrames.checkOperation`) refuses real traffic that breaks spec §5.1, and accepts the real implementation on the
/// same account and calldata. Each mutant replaces the implementation at IMPL, in a snapshot, by a small runtime: on
/// one selector it runs an optional STATICCALL, then forwards the clone's whole calldata by DELEGATECALL to a chosen
/// address; on any other selector (initHash(), which R reads through the clone) it forwards to a copy of the real
/// implementation. Both paths bubble the result. The mutants:
/// - a jump to R on SEL_SPEND, an entry outside the closed list (spec §5.1, lines 1372-1388; §4.1, lines 755-761);
/// - a jump to a copy of GlauxCold at another address than COLD (spec §5.1, lines 1365-1366: DELEGATECALL to COLD);
/// - a STATICCALL of the account frame to the SLH verifier before the jump (spec §5.1, line 1360: only C calls V);
/// - a STATICCALL of the account frame to C before the jump (spec §5.1, lines 1372-1388 and 1413: on these entries C
///   is reached from R).
/// The accesses that open no frame are attributed too (spec §4.1 and §5.1). Mutants of I read the code size, the code
/// hash, the code or the balance of C or of R, on the hot path of SEL_SPEND and before the jump of SEL_CONFIG. Mutants
/// of R (a runtime at COLD) and of C (a runtime at CHECKS) read a balance or run SELFDESTRUCT. Each runs once with the
/// forbidden access and once without it, or with the access aimed elsewhere: only the first is refused.
/// Each mutant is refused twice: by the whole rejected-configuration oracle and by `CoreFrames.checkOperation` alone,
/// each with its named reason. For the copy of R the whole oracle stops at the first foreign frame it meets, the
/// copy's initHash() read through the clone, which no core frame issued; the core check names the jump target. The verifier calls of a REPLACE block, of the INIT_RESERVE pair, of the proofs and of
/// the final spend, attributed to another frame, are refused by the trace oracle (UpdateSpendTraceOraclePropertyTest,
/// PT-12 to PT-15).
contract CoreFramesOracleTest is ConfigInitReserveBase {
    bytes1 internal constant OP_BALANCE = 0x31;
    bytes1 internal constant OP_EXTCODESIZE = 0x3b;
    bytes1 internal constant OP_EXTCODECOPY = 0x3c;
    bytes1 internal constant OP_EXTCODEHASH = 0x3f;
    /// @dev SELFDESTRUCT to 0xB0B (PUSH2 0x0B0B, SELFDESTRUCT).
    bytes internal constant SELFDESTRUCT_B0B = hex"610b0bff";
    /// @dev An address outside the core, for the controls of the inspections.
    address internal constant ELSEWHERE = address(uint160(0x0B0B));
    /// @dev Gas of each account and oracle call of the helpers: a SELFDESTRUCT under STATICCALL burns all the gas of
    /// its frame, so a fixed cap keeps that cost bounded and leaves the test the rest.
    uint256 internal constant CALL_GAS = 50_000_000;

    /// @dev A second address holding the GlauxCold runtime. In delegation the copy behaves as R: address(this) is the
    /// clone, never the copy's SELF.
    address internal constant COLD_DOUBLE = address(uint160(0xB006));
    /// @dev A copy of the real implementation runtime, immutables included: it serves initHash() for the mutants.
    address internal constant IMPL_COPY = address(uint160(0xB001));

    function setUp() public override {
        super.setUp();
        vm.etch(COLD_DOUBLE, CoreFrames.COLD.code);
        vm.etch(IMPL_COPY, CoreFrames.IMPL.code);
    }

    // ============================================================================================ mutants

    /// @dev STATICCALL with empty input and output to `target`, result dropped (PUSH0 x4, PUSH2 target, GAS,
    /// STATICCALL, POP): 10 bytes.
    function _staticPrefix(address target) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"5f5f5f5f61", uint16(uint160(target)), hex"5afa50");
    }

    /// @dev Copy the whole calldata, DELEGATECALL `to` with all gas, copy the return data, REVERT it on failure,
    /// RETURN it on success: 27 bytes. `at` is the offset of this code in the runtime (for the jump target).
    function _forward(address to, uint256 at) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"365f5f37", // CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
            hex"5f5f365f61", // PUSH0 PUSH0 CALLDATASIZE PUSH0 PUSH2
            uint16(uint160(to)),
            hex"5af4", // GAS DELEGATECALL
            hex"3d5f5f3e", // RETURNDATASIZE PUSH0 PUSH0 RETURNDATACOPY
            hex"60",
            uint8(at + 23),
            hex"57", // PUSH1 ok JUMPI
            hex"3d5ffd", // RETURNDATASIZE PUSH0 REVERT
            hex"5b3d5ff3" // ok: JUMPDEST RETURNDATASIZE PUSH0 RETURN
        );
    }

    /// @dev On selector `sel`: `prefix`, then forward to `to`; on any other selector (`initHash()`): return `initHash`
    /// inline with no outgoing call.
    function _mutantInline(bytes4 sel, bytes memory prefix, address to, bytes32 initHash)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory head = abi.encodePacked(
            hex"5f3560e01c63", // PUSH0 CALLDATALOAD PUSH1 0xe0 SHR PUSH4
            sel,
            hex"1460", // EQ PUSH1
            uint8(53),
            hex"57" // JUMPI
        );
        bytes memory retInitHash = abi.encodePacked(
            hex"7f", // PUSH32
            initHash,
            hex"5f5260205ff3" // PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
        );
        return bytes.concat(head, retInitHash, hex"5b", prefix, _forward(to, 54 + prefix.length));
    }

    /// @dev On selector `sel`: `prefix`, then forward to `to`; on any other selector: forward to IMPL_COPY (used to
    /// test that `initHash()` making a call is refused).
    function _mutant(bytes4 sel, bytes memory prefix, address to) internal pure returns (bytes memory) {
        bytes memory head = abi.encodePacked(
            hex"5f3560e01c63", // PUSH0 CALLDATALOAD PUSH1 0xe0 SHR PUSH4
            sel,
            hex"1460", // EQ PUSH1
            uint8(41),
            hex"57" // JUMPI
        );
        return bytes.concat(head, _forward(IMPL_COPY, 14), hex"5b", prefix, _forward(to, 42 + prefix.length));
    }

    /// @dev One access that opens no frame, its result dropped: BALANCE, EXTCODESIZE or EXTCODEHASH of `target`
    /// (PUSH2 target, op, POP), or EXTCODECOPY of its first byte to memory 0 (PUSH1 1, PUSH0, PUSH0, PUSH2 target,
    /// EXTCODECOPY).
    function _inspect(bytes1 op, address target) internal pure returns (bytes memory) {
        bytes2 t = bytes2(uint16(uint160(target)));
        if (op == OP_EXTCODECOPY) return abi.encodePacked(hex"60015f5f61", t, op);
        return abi.encodePacked(hex"61", t, op, hex"50");
    }

    /// @dev `prefix`, then REVERT with exactly `err` (PUSH2 len, PUSH2 offset, PUSH0, CODECOPY, PUSH2 len, PUSH0,
    /// REVERT, then the bytes of `err`).
    function _thenRevert(bytes memory prefix, bytes memory err) internal pure returns (bytes memory) {
        bytes2 len = bytes2(uint16(err.length));
        bytes2 at = bytes2(uint16(prefix.length + 13));
        return abi.encodePacked(prefix, hex"61", len, hex"61", at, hex"5f3961", len, hex"5ffd", err);
    }

    function _initHashOf(address account) internal view returns (bytes32) {
        (bool ok, bytes memory ret) = account.staticcall(abi.encodePacked(CoreFrames.INIT_HASH_SELECTOR));
        assertTrue(ok, "fixture: initHash() failed");
        assertEq(ret.length, 32, "fixture: initHash() length");
        return abi.decode(ret, (bytes32));
    }

    // ============================================================================================ oracles

    /// @notice The real rejected-configuration oracle, as an external call, so that a refusal can be observed.
    function rejectedOracle(address account, uint256 value, bytes calldata data, bytes calldata err) external {
        _rejectsReserveWith(account, value, data, err);
    }

    /// @notice The core frame check alone, as an external call.
    function coreCheck(VmSafe.AccountAccess[] memory d, address account) external pure returns (uint256) {
        return CoreFrames.checkOperation(d, account);
    }

    /// @dev The helpers below cap each call at `CALL_GAS`, so that a mutant that burns its whole allowance (a
    /// SELFDESTRUCT under STATICCALL) leaves gas for the checks that follow.
    /// With `runtime` at IMPL (empty: the real implementation), `data` reverts with exactly `err` on a plain call.
    function _outcome(address account, bytes memory runtime, bytes memory data, bytes memory err) internal {
        _outcomeAt(account, CoreFrames.IMPL, runtime, data, err);
    }

    /// @dev `_outcome` with `runtime` at `where`.
    function _outcomeAt(address account, address where, bytes memory runtime, bytes memory data, bytes memory err)
        internal
    {
        uint256 id = vm.snapshotState();
        if (runtime.length != 0) vm.etch(where, runtime);
        (bool ok, bytes memory ret) = account.call{gas: CALL_GAS}(data);
        assertFalse(ok, "fixture: the call succeeds");
        assertEq(ret, err, "fixture: the call reverts with other data");
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev The oracle on (`account`, `data`) with the real implementation: accepted.
    function _accepted(address account, bytes memory data, bytes memory err) internal {
        _acceptedWith(account, "", data, err);
    }

    /// @dev The oracle on (`account`, `data`) with `runtime` at IMPL (empty: the real implementation): accepted.
    function _acceptedWith(address account, bytes memory runtime, bytes memory data, bytes memory err) internal {
        _acceptedAt(account, CoreFrames.IMPL, runtime, data, err);
    }

    /// @dev `_acceptedWith` with `runtime` at `where`. The core check alone accepts the recorded diff of the same call.
    function _acceptedAt(address account, address where, bytes memory runtime, bytes memory data, bytes memory err)
        internal
    {
        uint256 id = vm.snapshotState();
        if (runtime.length != 0) vm.etch(where, runtime);
        (bool ok, bytes memory ret) =
            address(this).call{gas: CALL_GAS}(abi.encodeCall(this.rejectedOracle, (account, 0, data, err)));
        if (!ok) emit log_named_bytes("oracle refusal", ret);
        assertTrue(ok, "control: the oracle refuses the expected runtime");
        if (where != CoreFrames.IMPL) {
            vm.startStateDiffRecording();
            (bool called,) = account.call{gas: CALL_GAS}(data);
            VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
            assertFalse(called, "fixture: the control call succeeds");
            (ok, ret) = address(this).call(abi.encodeCall(this.coreCheck, (d, account)));
            if (!ok) emit log_named_bytes("core refusal", ret);
            assertTrue(ok, "control: the core check refuses the expected runtime");
        }
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev With `runtime` at IMPL: the whole oracle refuses with `reason`, and `CoreFrames.checkOperation` alone, on
    /// the recorded diff of the same call, refuses with `coreReason`.
    function _refused(
        address account,
        bytes memory runtime,
        bytes memory data,
        bytes memory err,
        string memory reason,
        string memory coreReason
    ) internal {
        _refusedAt(account, CoreFrames.IMPL, runtime, data, err, reason, coreReason);
    }

    /// @dev `_refused` with `runtime` at `where`.
    function _refusedAt(
        address account,
        address where,
        bytes memory runtime,
        bytes memory data,
        bytes memory err,
        string memory reason,
        string memory coreReason
    ) internal {
        uint256 id = vm.snapshotState();
        vm.etch(where, runtime);
        (bool ok, bytes memory ret) =
            address(this).call{gas: CALL_GAS}(abi.encodeCall(this.rejectedOracle, (account, 0, data, err)));
        assertFalse(ok, string.concat("mutant accepted: ", reason));
        if (!_contains(ret, bytes(reason))) emit log_named_bytes("oracle refusal", ret);
        assertTrue(_contains(ret, bytes(reason)), string.concat("mutant refused for another reason than: ", reason));

        vm.startStateDiffRecording();
        (bool called,) = account.call{gas: CALL_GAS}(data);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        assertFalse(called, "fixture: the mutant call succeeds");
        (ok, ret) = address(this).call(abi.encodeCall(this.coreCheck, (d, account)));
        assertFalse(ok, string.concat("core check accepted the mutant: ", coreReason));
        if (!_contains(ret, bytes(coreReason))) emit log_named_bytes("core refusal", ret);
        assertTrue(
            _contains(ret, bytes(coreReason)), string.concat("core check refused for another reason: ", coreReason)
        );
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    function _contains(bytes memory hay, bytes memory needle) internal pure returns (bool) {
        if (needle.length > hay.length) return false;
        for (uint256 i = 0; i + needle.length <= hay.length; i++) {
            bool same = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    same = false;
                    break;
                }
            }
            if (same) return true;
        }
        return false;
    }

    /// @dev A rejected INIT_RESERVE: a valid block with one trailing byte, BadEncoding at the end-of-calldata check
    /// of R, after the jump, the calls to C and every verifier call (spec §7.4).
    function _rejectedReserve() internal returns (Acct memory a, bytes memory data) {
        a = _singleAccount("core frames", 4, 2, 0, 3);
        ReserveOp memory op = _reserveOp(a, 1, 3, 0x4, "core frames");
        data = bytes.concat(ReserveOps.encode(op), hex"00");
    }

    // ============================================================================================== tests

    function test_coreFrames_jumpFromAnEntryOutsideTheClosedListIsRefused() public {
        (Acct memory a,) = _rejectedReserve();
        bytes memory spend = abi.encodePacked(SEL_SPEND, bytes32(0));
        (bool ok, bytes memory realErr) = a.addr.call(spend);
        assertFalse(ok, "fixture: the short spend succeeds");
        // Control: the real implementation refuses SEL_SPEND in I, without a jump, and the oracle accepts that trace.
        _accepted(a.addr, spend, realErr);
        // Mutant: the implementation jumps to R on SEL_SPEND; R refuses the entry with BadState (spec §5.1, line 1407).
        bytes memory runtime = _mutantInline(SEL_SPEND, "", CoreFrames.COLD, _initHashOf(a.addr));
        _outcome(a.addr, runtime, spend, errBadState());
        _refused(
            a.addr,
            runtime,
            spend,
            errBadState(),
            "core: a jump to R outside the closed list",
            "core: a jump to R outside the closed list"
        );
    }

    function test_coreFrames_jumpToADoubleOfRIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        bytes32 h = _initHashOf(a.addr);
        _accepted(a.addr, data, errBadEncoding());
        // Control on the mechanics: the clean wrapper jumping to the true R passes the whole oracle; only the target
        // of the jump differs in the mutant.
        _outcome(a.addr, "", data, errBadEncoding());
        bytes memory clean = _mutantInline(SEL_CONFIG, "", CoreFrames.COLD, h);
        _acceptedWith(a.addr, clean, data, errBadEncoding());
        bytes memory runtime = _mutantInline(SEL_CONFIG, "", COLD_DOUBLE, h);
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "rejected config: delegate caller",
            "core: jump: unexpected delegation target"
        );
    }

    function test_coreFrames_verifierCalledByTheAccountFrameIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _accepted(a.addr, data, errBadEncoding());
        bytes memory runtime =
            _mutantInline(SEL_CONFIG, _staticPrefix(CoreFrames.SLH_VERIFIER), CoreFrames.COLD, _initHashOf(a.addr));
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "rejected config: SLH verifier reached by the account frame",
            "core: the account frame reached the SLH verifier"
        );
    }

    function test_coreFrames_checksReachedFromTheAccountFrameIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _accepted(a.addr, data, errBadEncoding());
        bytes memory runtime =
            _mutantInline(SEL_CONFIG, _staticPrefix(CoreFrames.CHECKS), CoreFrames.COLD, _initHashOf(a.addr));
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "rejected config: operational CALL",
            "core: the account frame reached C outside SEL_PQ_SPEND"
        );
    }

    function test_coreFrames_coldReachedByStaticCallFromAccountFrameIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _accepted(a.addr, data, errBadEncoding());
        bytes memory runtime =
            _mutantInline(SEL_CONFIG, _staticPrefix(CoreFrames.COLD), CoreFrames.COLD, _initHashOf(a.addr));
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "rejected config: operational CALL",
            "core: the account frame reached R by STATICCALL"
        );
    }

    function test_coreFrames_closedListEntryWithoutJumpIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _accepted(a.addr, data, errBadEncoding());
        // Reverts directly in I with errBadEncoding(), without jumping to R.
        bytes memory runtime = abi.encodePacked(hex"63", bytes4(errBadEncoding()), hex"5f526004601cfd");
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "core: an entry of the closed list did not jump to R",
            "core: an entry of the closed list did not jump to R"
        );
    }

    function test_coreFrames_initHashMakingACallIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _accepted(a.addr, data, errBadEncoding());
        bytes memory runtime = _mutant(SEL_CONFIG, "", CoreFrames.COLD);
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "rejected config: unexpected delegation",
            "core: initHash() made a call"
        );
    }

    /// @notice I reads the code size, the code hash, the code or the balance of C or of R on the hot path of SEL_SPEND:
    /// refused (spec §4.1). Controls: the same runtime with no access, and with the access aimed at an address outside
    /// the core, is accepted.
    function test_coreFrames_inspectionOfCOrRByTheAccountFrameIsRefused() public {
        (Acct memory a,) = _rejectedReserve();
        bytes memory spend = abi.encodePacked(SEL_SPEND, bytes32(0));
        (bool ok, bytes memory realErr) = a.addr.call(spend);
        assertFalse(ok, "fixture: the short spend succeeds");
        _acceptedWith(a.addr, _thenRevert("", realErr), spend, realErr);
        bytes1[4] memory ops = [OP_EXTCODESIZE, OP_EXTCODEHASH, OP_EXTCODECOPY, OP_BALANCE];
        address[2] memory core = [CoreFrames.COLD, CoreFrames.CHECKS];
        uint256 refused;
        for (uint256 o = 0; o < ops.length; o++) {
            _acceptedWith(a.addr, _thenRevert(_inspect(ops[o], ELSEWHERE), realErr), spend, realErr);
            for (uint256 t = 0; t < core.length; t++) {
                bytes memory runtime = _thenRevert(_inspect(ops[o], core[t]), realErr);
                _outcome(a.addr, runtime, spend, realErr);
                _refused(
                    a.addr,
                    runtime,
                    spend,
                    realErr,
                    "core: the account frame inspected C or R",
                    "core: the account frame inspected C or R"
                );
                refused++;
            }
        }
        assertEq(refused, 8, "mutants of the hot path");
    }

    /// @notice I reads the code size of R before the jump of SEL_CONFIG: refused (spec §5.1: outside the jump I does not
    /// access R). Control: the clean wrapper is accepted (`test_coreFrames_jumpToADoubleOfRIsRefused`).
    function test_coreFrames_inspectionOfRBeforeTheJumpIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        bytes32 h = _initHashOf(a.addr);
        bytes memory runtime = _mutantInline(SEL_CONFIG, _inspect(OP_EXTCODESIZE, CoreFrames.COLD), CoreFrames.COLD, h);
        _acceptedWith(
            a.addr,
            _mutantInline(SEL_CONFIG, _inspect(OP_EXTCODESIZE, ELSEWHERE), CoreFrames.COLD, h),
            data,
            errBadEncoding()
        );
        _outcome(a.addr, runtime, data, errBadEncoding());
        _refused(
            a.addr,
            runtime,
            data,
            errBadEncoding(),
            "core: the account frame inspected C or R",
            "core: the account frame inspected C or R"
        );
    }

    /// @notice A runtime at COLD that reads a balance, or runs SELFDESTRUCT, in the jump of SEL_CONFIG: refused (spec
    /// §5.1, "Limiti di R"). Controls: the same runtime without the access is accepted.
    function test_coreFrames_balanceOrSelfdestructInRIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        bytes memory err = errBadEncoding();
        _acceptedAt(a.addr, CoreFrames.COLD, _thenRevert("", err), data, err);
        bytes memory balance = _thenRevert(_inspect(OP_BALANCE, ELSEWHERE), err);
        _outcomeAt(a.addr, CoreFrames.COLD, balance, data, err);
        _refusedAt(a.addr, CoreFrames.COLD, balance, data, err, "core: R read a balance", "core: R read a balance");

        // A frame that ends with SELFDESTRUCT returns no data: the cold helper of I answers BadState.
        _acceptedAt(a.addr, CoreFrames.COLD, hex"00", data, errBadState());
        _outcomeAt(a.addr, CoreFrames.COLD, SELFDESTRUCT_B0B, data, errBadState());
        _refusedAt(
            a.addr,
            CoreFrames.COLD,
            SELFDESTRUCT_B0B,
            data,
            errBadState(),
            "core: R issued SELFDESTRUCT",
            "core: R issued SELFDESTRUCT"
        );
    }

    /// @notice A runtime at CHECKS that reads a balance when R asks it: refused (spec §5.1, "Purezza di C"). Control:
    /// the same runtime without the access is accepted.
    function test_coreFrames_balanceInCIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        bytes memory err = errBadEncoding();
        _acceptedAt(a.addr, CoreFrames.CHECKS, _thenRevert("", err), data, err);
        bytes memory balance = _thenRevert(_inspect(OP_BALANCE, ELSEWHERE), err);
        _outcomeAt(a.addr, CoreFrames.CHECKS, balance, data, err);
        _refusedAt(a.addr, CoreFrames.CHECKS, balance, data, err, "core: C read a balance", "core: C read a balance");
    }

    /// @notice A runtime at CHECKS that runs SELFDESTRUCT when R asks it: refused (spec §5.1, "Purezza di C"). Under
    /// STATICCALL the SELFDESTRUCT fails with no data and the bridge of R answers BadState. The recorder still lists
    /// the SELFDESTRUCT (measured on Forge 1.7.1). Control: a runtime that reverts with no data is accepted.
    function test_coreFrames_selfdestructInCIsRefused() public {
        (Acct memory a, bytes memory data) = _rejectedReserve();
        _acceptedAt(a.addr, CoreFrames.CHECKS, hex"5f5ffd", data, errBadState());
        _outcomeAt(a.addr, CoreFrames.CHECKS, SELFDESTRUCT_B0B, data, errBadState());
        _refusedAt(
            a.addr,
            CoreFrames.CHECKS,
            SELFDESTRUCT_B0B,
            data,
            errBadState(),
            "core: C issued SELFDESTRUCT",
            "core: C issued SELFDESTRUCT"
        );
    }

    /// The two passes of CoreFrames compare the recorder kind as a number and read it, with the account, from the
    /// memory struct: this pins the order of `VmSafe.AccountAccessKind`, that read, and which entries are attributed.
    function test_coreFrames_recorderKindOrder() public pure {
        VmSafe.AccountAccessKind[11] memory kinds = [
            VmSafe.AccountAccessKind.Call,
            VmSafe.AccountAccessKind.DelegateCall,
            VmSafe.AccountAccessKind.CallCode,
            VmSafe.AccountAccessKind.StaticCall,
            VmSafe.AccountAccessKind.Create,
            VmSafe.AccountAccessKind.SelfDestruct,
            VmSafe.AccountAccessKind.Resume,
            VmSafe.AccountAccessKind.Balance,
            VmSafe.AccountAccessKind.Extcodesize,
            VmSafe.AccountAccessKind.Extcodehash,
            VmSafe.AccountAccessKind.Extcodecopy
        ];
        address[3] memory targets = [CoreFrames.CHECKS, CoreFrames.COLD, ELSEWHERE];
        VmSafe.AccountAccess memory x;
        for (uint256 i = 0; i < kinds.length; i++) {
            assertEq(uint256(kinds[i]), i, "kind order");
            for (uint256 t = 0; t < targets.length; t++) {
                x.kind = kinds[i];
                x.account = targets[t];
                x.accessor = address(0xdead);
                (uint256 k, address target) = CoreFrames.kindAndTarget(x);
                assertEq(k, i, "kind read");
                assertEq(target, targets[t], "account read");
                bool opener = CoreFrames.opensFrame(x);
                assertEq(opener, i < 5, "opener kinds");
                bool expected = opener || x.kind == VmSafe.AccountAccessKind.SelfDestruct
                    || x.kind == VmSafe.AccountAccessKind.Balance
                    || (x.kind != VmSafe.AccountAccessKind.Resume && targets[t] != ELSEWHERE);
                assertEq(CoreFrames.attributed(k, target), expected, "attributed entries");
            }
        }
    }

    function test_coreFrames_emptyDiffIsRefused() public {
        VmSafe.AccountAccess[] memory empty = new VmSafe.AccountAccess[](0);
        (bool ok, bytes memory ret) = address(this).call(abi.encodeCall(this.coreCheck, (empty, address(0x1234))));
        assertFalse(ok, "empty diff accepted");
        assertTrue(_contains(ret, bytes("core: no operation of the account in the diff")), "unexpected refusal");
    }
}
