// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {
    ANCHORED,
    BadEncoding,
    BadState,
    LOCK,
    LOW64,
    MODE_PQ,
    NoModule,
    PQ_ROOT_SLOT,
    ROTATED,
    SEL_CONFIG,
    SEL_EXEC4337,
    SEL_INIT,
    SEL_MIGRA,
    SEL_PQ_CERT,
    SEL_PQ_MODULE,
    SEL_PQ_SPEND,
    SEL_PUBLISH,
    SEL_SPEND,
    SEL_UPDATE_SPEND,
    SEL_UPGRADE,
    STATE_SLOT,
    UPGRADED
} from "../../src/lib/GlauxConstants.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";

/// @dev A foreign frame for the cold runtime. It answers initHash() with a chosen number of bytes and delegates every
/// other input to `TARGET` with the original calldata.
contract InitHashFrame {
    address private immutable TARGET;
    uint256 private immutable SIZE;

    constructor(address target, uint256 size) {
        TARGET = target;
        SIZE = size;
    }

    fallback() external payable {
        address target = TARGET;
        uint256 size = SIZE;
        if (msg.sig == bytes4(keccak256("initHash()"))) {
            assembly {
                mstore(0, 1)
                return(0, size)
            }
        }
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// @notice The boundary between the account and its cold runtime, and the limits of the cold runtime (spec §5.1).
/// @dev The account implementation is called directly: the cold helper does not depend on the clone. Three raw
/// doubles, placed at the cold address after the account exists, produce the replies and the reverts.
contract GlauxColdBoundaryTest is Test {
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
    address internal constant PROXY_ADDR = address(0xD001);

    /// @dev return(calldata[4:])
    bytes internal constant RETURN_TAIL = hex"600436038060045f375ff3";
    /// @dev revert(calldata[4:])
    bytes internal constant REVERT_TAIL = hex"600436038060045f375ffd";
    /// @dev sstore(0, 1), then return(calldata[4:])
    bytes internal constant WRITE_THEN_RETURN_TAIL = hex"60015f55600436038060045f375ff3";

    address internal account;
    bytes internal coldRuntime;

    function setUp() public {
        // The constructors pin the runtimes of the curve backend and of the SLH verifier, so both are placed first.
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        bytes memory args = abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR);
        account = deployCode("GlauxAccount.sol:GlauxAccount", args);
        coldRuntime = COLD_ADDR.code;
        // An EIP-1167 proxy of the cold runtime: a foreign frame that delegates every input unchanged.
        bytes memory head = hex"363d3d373d3d3d363d73";
        bytes memory tail = hex"5af43d82803e903d91602b57fd5bf3";
        vm.etch(PROXY_ADDR, abi.encodePacked(head, COLD_ADDR, tail));
    }

    // ------------------------------------------------------------------------------------------- account helper

    /// @notice The helper accepts a reply only when it is 128 bytes long and its first word is one, on every entry that
    /// reaches it at dispatch. Where an entry has no result words, the account ignores r1, r2 and r3 (spec §5.1).
    function test_helper_acceptsOnlyFourWordsWithLeadingOne() public {
        vm.etch(COLD_ADDR, RETURN_TAIL);
        bytes4[3] memory noResult = [SEL_PQ_CERT, SEL_CONFIG, SEL_PQ_MODULE];
        for (uint256 e; e < noResult.length; ++e) {
            (bool ok, bytes memory ret) = _callSel(account, noResult[e], _reply(1, 128));
            assertTrue(ok, "canonical reply rejected");
            assertEq(ret.length, 0, "the account returned the cold reply");
            (ok, ret) = _callSel(account, noResult[e], abi.encode(uint256(1), uint256(11), uint256(22), uint256(33)));
            assertTrue(ok, "reply with non-zero unused words rejected");
            assertEq(ret.length, 0, "the account returned non-zero unused words");
        }
        // SEL_UPDATE_SPEND reads r1, r2 and r3. A canonical reply with a spendable staged state passes the helper:
        // the operation goes on to the final spend, which rejects this calldata with an error of its own.
        (bool okSpend, bytes memory retSpend) =
            _callSel(account, SEL_UPDATE_SPEND, abi.encode(uint256(1), ANCHORED, bytes32(0), uint256(36)));
        assertFalse(okSpend, "control: the final spend accepted a reply-only calldata");
        assertEq(retSpend.length, 4, "control: the final spend error is not one selector");
        assertTrue(bytes4(retSpend) != BadState.selector, "control: the canonical reply stopped at the helper");

        bytes4[4] memory entries = [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_PQ_MODULE];
        uint256[10] memory lengths = [uint256(0), 1, 31, 32, 64, 96, 127, 129, 160, 256];
        uint256[5] memory firsts = [uint256(0), 2, 1 << 248, 1 << 255, type(uint256).max];
        for (uint256 e; e < entries.length; ++e) {
            for (uint256 i; i < lengths.length; ++i) {
                _expectErrorSel(
                    account,
                    entries[e],
                    _shapedReply(1, lengths[i]),
                    BadState.selector,
                    "reply of a wrong length accepted"
                );
            }
            for (uint256 i; i < firsts.length; ++i) {
                _expectErrorSel(
                    account,
                    entries[e],
                    _shapedReply(firsts[i], 128),
                    BadState.selector,
                    "reply with a wrong first word accepted"
                );
            }
        }
    }

    /// @notice A revert of the cold runtime reaches the caller with the same bytes, whatever they are, on every entry
    /// that reaches the helper at dispatch; a Panic included.
    function test_helper_propagatesColdRevertData() public {
        vm.etch(COLD_ADDR, REVERT_TAIL);
        bytes4[4] memory entries = [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_PQ_MODULE];
        uint256[9] memory lengths = [uint256(0), 1, 3, 4, 5, 32, 36, 128, 1000];
        bytes memory panic = abi.encodeWithSignature("Panic(uint256)", uint256(0x11));
        for (uint256 e; e < entries.length; ++e) {
            for (uint256 i; i < lengths.length; ++i) {
                bytes memory payload = _noise(lengths[i], i);
                (bool ok, bytes memory ret) = _callSel(account, entries[e], payload);
                assertFalse(ok, "cold revert accepted");
                assertEq(ret, payload, "cold revert data changed");
            }
            (bool okPanic, bytes memory retPanic) = _callSel(account, entries[e], panic);
            assertFalse(okPanic, "cold panic accepted");
            assertEq(retPanic, panic, "cold panic data changed");
            // A reverted frame is never a reply, even with the accepted shape.
            bytes memory shaped = _reply(1, 128);
            (bool accepted, bytes memory data) = _callSel(account, entries[e], shaped);
            assertFalse(accepted, "reverted reply accepted");
            assertEq(data, shaped, "reverted reply data changed");
        }
    }

    /// @notice With no code at the cold address the operation fails with BadState, on every entry that reaches the
    /// helper at dispatch: no storage write, no log and no call of the account frame.
    function test_helper_missingColdCode_badState() public {
        vm.etch(COLD_ADDR, "");
        bytes4[4] memory entries = [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_PQ_MODULE];
        vm.recordLogs();
        for (uint256 e; e < entries.length; ++e) {
            _expectErrorSel(account, entries[e], "", BadState.selector, "no cold code, empty body");
            _expectErrorSel(account, entries[e], _reply(1, 128), BadState.selector, "no cold code, shaped body");
            _assertNoCallNorWrite(entries[e], _reply(1, 128), "no cold code");
        }
        assertEq(vm.getRecordedLogs().length, 0, "log emitted with missing cold code");
        assertEq(_slot(account, STATE_SLOT), 0, "state written");
        assertEq(_slot(account, PQ_ROOT_SLOT), 0, "root written");
    }

    /// @notice A write made by the cold frame is rolled back when its reply has a wrong shape, on every entry that
    /// reaches the helper at dispatch; the account frame makes no call after such a reply.
    function test_helper_malformedReply_rollsBackColdWrites() public {
        vm.etch(COLD_ADDR, WRITE_THEN_RETURN_TAIL);
        bytes4[3] memory noResult = [SEL_PQ_CERT, SEL_CONFIG, SEL_PQ_MODULE];
        for (uint256 e; e < noResult.length; ++e) {
            vm.store(account, bytes32(0), bytes32(0));
            (bool ok,) = _callSel(account, noResult[e], _reply(1, 128));
            assertTrue(ok, "control: canonical reply rejected");
            assertEq(_slot(account, 0), 1, "control: the double did not write in the account");
        }
        bytes4[4] memory entries = [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_PQ_MODULE];
        for (uint256 e; e < entries.length; ++e) {
            vm.store(account, bytes32(0), bytes32(0));
            _expectErrorSel(account, entries[e], _shapedReply(1, 127), BadState.selector, "short reply accepted");
            _expectErrorSel(account, entries[e], _shapedReply(1, 129), BadState.selector, "long reply accepted");
            _expectErrorSel(account, entries[e], _shapedReply(2, 128), BadState.selector, "wrong first word accepted");
            assertEq(_slot(account, 0), 0, "a write survived a malformed reply");
            _assertNoCallNorWrite(entries[e], _shapedReply(2, 128), "malformed reply");
        }
    }

    // --------------------------------------------------------------------------------------------- cold runtime

    /// @notice Called directly, the cold runtime rejects every input before any storage access and any call.
    function test_cold_directCall_badStateWithoutStorageAccess() public {
        bytes[] memory inputs = new bytes[](8);
        inputs[0] = "";
        inputs[1] = abi.encodePacked(SEL_PQ_CERT);
        inputs[2] = abi.encodePacked(SEL_PQ_CERT, hex"01");
        inputs[3] = abi.encodePacked(SEL_CONFIG, hex"01");
        inputs[4] = abi.encodePacked(SEL_UPDATE_SPEND, hex"01");
        inputs[5] = abi.encodePacked(SEL_INIT, hex"01");
        inputs[6] = abi.encodeWithSignature("initHash()");
        inputs[7] = hex"34ac88";
        vm.deal(address(this), 1 ether);
        vm.expectCall(CHECKS_ADDR, bytes(""), 0);
        vm.record();
        for (uint256 i; i < inputs.length; ++i) {
            for (uint256 value; value < 2; ++value) {
                (bool ok, bytes memory ret) = COLD_ADDR.call{value: value}(inputs[i]);
                _assertBadState(ok, ret, "direct call");
            }
            (bool okStatic, bytes memory retStatic) = COLD_ADDR.staticcall(inputs[i]);
            _assertBadState(okStatic, retStatic, "direct static call");
        }
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(COLD_ADDR);
        assertEq(reads.length, 0, "direct call read storage");
        assertEq(writes.length, 0, "direct call wrote storage");
        assertEq(COLD_ADDR.balance, 0, "direct call left value in the cold runtime");
    }

    /// @notice Under delegation on an anchored frame with a valid initHash(), the cold runtime serves only the
    /// entries of the closed list that this build serves (SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_MIGRA, SEL_PQ_MODULE and
    /// SEL_INIT, the step 7 of a birth with fingerprints): every other input is BadState with zero storage accesses, zero initHash()
    /// reads and zero calls to the checks contract (spec §5.1).
    /// @dev InitHashFrame answers initHash() itself, so the view selector is sent through the EIP-1167 proxy, which
    /// delegates every input, initHash() included, to the cold runtime.
    function test_cold_delegated_rejectsEveryOtherInput() public {
        address frame = address(new InitHashFrame(COLD_ADDR, 32));
        vm.store(frame, bytes32(STATE_SLOT), bytes32(ANCHORED));
        vm.store(PROXY_ADDR, bytes32(STATE_SLOT), bytes32(ANCHORED));

        // Positive control: the served entries pass the dispatch and go on to their own checks (not BadState).
        bytes4[8] memory served = _served();
        for (uint256 i; i < served.length; ++i) {
            if (served[i] == SEL_PQ_MODULE) vm.store(frame, bytes32(STATE_SLOT), bytes32(ANCHORED | MODE_PQ));
            (bool okServed, bytes memory retServed) = frame.call(abi.encodePacked(served[i], hex"01"));
            if (served[i] == SEL_PQ_MODULE) vm.store(frame, bytes32(STATE_SLOT), bytes32(ANCHORED));
            assertFalse(okServed, "served entry succeeded on truncated body");
            assertTrue(
                retServed.length != 4 || bytes4(retServed) != BadState.selector, "served entry stopped at BadState"
            );
        }

        vm.expectCall(CHECKS_ADDR, bytes(""), 0);
        vm.expectCall(frame, abi.encodeWithSignature("initHash()"), 0);
        bytes memory body = hex"01";
        vm.record();
        (bool ok, bytes memory ret) = frame.call("");
        _assertBadState(ok, ret, "empty calldata");
        for (uint256 a; a < served.length; ++a) {
            for (uint256 cut = 1; cut < 4; ++cut) {
                bytes memory prefix = new bytes(cut);
                for (uint256 i; i < cut; ++i) {
                    prefix[i] = served[a][i];
                }
                (ok, ret) = frame.call(prefix);
                _assertBadState(ok, ret, "selector prefix");
            }
            for (uint256 bit; bit < 32; ++bit) {
                bytes4 sel = served[a] ^ bytes4(uint32(uint256(1) << bit));
                if (_isServed(sel)) continue;
                (ok, ret) = frame.call(abi.encodePacked(sel, body));
                _assertBadState(ok, ret, "selector one bit away");
            }
        }
        bytes4[3] memory unlisted = [SEL_SPEND, SEL_PQ_SPEND, SEL_EXEC4337];
        for (uint256 i; i < unlisted.length; ++i) {
            (ok, ret) = frame.call(abi.encodePacked(unlisted[i], body));
            _assertBadState(ok, ret, "a compact selector outside the list");
        }
        (ok, ret) = PROXY_ADDR.call(abi.encodeWithSignature("initHash()"));
        _assertBadState(ok, ret, "a view selector");
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(frame);
        assertEq(reads.length, 0, "unlisted selector read storage");
        assertEq(writes.length, 0, "unlisted selector wrote storage");
        (reads, writes) = vm.accesses(PROXY_ADDR);
        assertEq(reads.length, 0, "view selector read storage");
        assertEq(writes.length, 0, "view selector wrote storage");
    }

    /// @notice Any arbitrary 4-byte selector outside the served entries is rejected with BadState and no side effects.
    function testFuzz_cold_delegated_rejectsAnyUnlistedSelector(bytes4 sel, bytes calldata tail) public {
        vm.assume(!_isServed(sel));
        vm.assume(sel != bytes4(keccak256("initHash()")));
        address frame = address(new InitHashFrame(COLD_ADDR, 32));
        vm.store(frame, bytes32(STATE_SLOT), bytes32(ANCHORED));
        vm.expectCall(CHECKS_ADDR, bytes(""), 0);
        vm.expectCall(frame, abi.encodeWithSignature("initHash()"), 0);
        vm.record();
        (bool ok, bytes memory ret) = frame.call(abi.encodePacked(sel, tail));
        _assertBadState(ok, ret, "fuzzed unlisted selector");
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(frame);
        assertEq(reads.length, 0, "fuzzed unlisted selector read storage");
        assertEq(writes.length, 0, "fuzzed unlisted selector wrote storage");
    }

    /// @notice The cold runtime contains no instruction that could move value, run other code or keep transient
    /// state (spec §5.1). PUSH immediates and the compiler's trailing note are not instructions.
    function test_cold_runtime_hasNoForbiddenInstruction() public view {
        (bool clean, uint256 forbiddenAt, uint256 staticCalls) = _scanColdRuntime(coldRuntime);
        assertTrue(clean, string.concat("forbidden instruction at ", vm.toString(forbiddenAt)));
        // The read of the creation hash, the bridge to the checks contract and the seven sites of the curve backends
        // that verify the pair of an INIT_RESERVE block (spec §5.2): the P-256 precompile, the two probes of its
        // presence (the known vector, then the same vector over another digest), the software verifier, the two
        // SHA-256 calls of WebAuthn and ecrecover.
        assertEq(staticCalls, 9, "outgoing call sites");
    }

    /// @notice Controls of the bytecode scanner (spec ES-14): reachable forbidden opcodes fail, PUSH immediates
    /// pass, and a trailing data section is excluded only when unreachable.
    function test_cold_runtime_scannerControls() public pure {
        // Reachable CALL, CALLCODE, DELEGATECALL and SELFDESTRUCT must fail.
        bytes1[4] memory ops = [bytes1(0xf1), bytes1(0xf2), bytes1(0xf4), bytes1(0xff)];
        for (uint256 i; i < ops.length; ++i) {
            (bool clean,,) = _scanColdRuntime(abi.encodePacked(ops[i], hex"00"));
            assertFalse(clean, "reachable forbidden opcode missed");
        }
        // The same bytes inside a PUSH4 immediate must pass.
        (bool pushOk,,) = _scanColdRuntime(hex"63f1f2f4ff00");
        assertTrue(pushOk, "forbidden bytes inside PUSH immediate flagged");

        // Trailing data preceded by INVALID with no JUMPDEST is unreachable and excluded.
        (bool tailExcluded,,) = _scanColdRuntime(hex"fef10001");
        assertTrue(tailExcluded, "provably unreachable tail was not excluded");

        // A valid JUMPDEST inside the tail makes it executable: CALL in the tail must fail.
        (bool tailJumpdest,,) = _scanColdRuntime(hex"fe5bf10002");
        assertFalse(tailJumpdest, "tail with valid JUMPDEST was excluded");

        // A tail not preceded by a flow-closing opcode is executable: CALL in the tail must fail.
        (bool tailFallthrough,,) = _scanColdRuntime(hex"5ff10001");
        assertFalse(tailFallthrough, "tail reachable by fall-through was excluded");
    }

    /// @dev Linear disassembly from pc 0 skipping PUSH1..PUSH32 immediates (spec ES-14). A CBOR-length tail is
    /// excluded only if preceded by a flow-closing instruction on an instruction boundary and containing no valid
    /// JUMPDEST; otherwise the entire runtime is scanned.
    function _scanColdRuntime(bytes memory code)
        private
        pure
        returns (bool clean, uint256 firstForbiddenAt, uint256 staticCalls)
    {
        uint256 length = code.length;
        uint256 scanEnd = length;
        if (length >= 2) {
            uint256 tailLen = (uint256(uint8(code[length - 2])) << 8) | uint8(code[length - 1]);
            if (tailLen + 2 < length) {
                uint256 candidateEnd = length - 2 - tailLen;
                uint256 pc;
                uint8 lastOp;
                bool aligned = true;
                while (pc < candidateEnd) {
                    uint8 op = uint8(code[pc]);
                    lastOp = op;
                    if (op >= 0x60 && op <= 0x7f) {
                        uint256 step = 1 + (op - 0x5f);
                        if (pc + step > candidateEnd) {
                            aligned = false;
                            break;
                        }
                        pc += step;
                    } else {
                        ++pc;
                    }
                }
                bool closesFlow = lastOp == 0x00 || lastOp == 0xf3 || lastOp == 0xfd || lastOp == 0xfe || lastOp == 0x56;
                if (aligned && closesFlow) {
                    bool hasJumpdest;
                    while (pc < length) {
                        uint8 op = uint8(code[pc]);
                        if (op == 0x5b) {
                            hasJumpdest = true;
                            break;
                        }
                        pc += (op >= 0x60 && op <= 0x7f) ? 1 + (op - 0x5f) : 1;
                    }
                    if (!hasJumpdest) scanEnd = candidateEnd;
                }
            }
        }
        for (uint256 i; i < scanEnd; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            // CREATE, CALL, CALLCODE, DELEGATECALL, CREATE2, SELFDESTRUCT, TLOAD, TSTORE, BALANCE, SELFBALANCE, ORIGIN.
            bool forbidden = op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xff
                || op == 0x5c || op == 0x5d || op == 0x31 || op == 0x47 || op == 0x32;
            if (forbidden) return (false, i, staticCalls);
            if (op == 0xfa) ++staticCalls;
        }
        return (true, 0, staticCalls);
    }

    // ---------------------------------------------------------------------------------------- certificate body

    /// @notice State guards and upgraded dispatch without a core precede the certificate checks.
    function test_cert_stateGuard_rejectsBeforeChecks() public {
        vm.expectCall(CHECKS_ADDR, bytes(""), 0);
        uint256 tested;
        for (uint256 mask; mask < 16; ++mask) {
            uint256 st;
            if (mask & 1 != 0) st |= ANCHORED;
            if (mask & 2 != 0) st |= MODE_PQ;
            if (mask & 4 != 0) st |= LOCK;
            if (mask & 8 != 0) st |= UPGRADED;
            if (st == ANCHORED || st == (ANCHORED | MODE_PQ)) continue;
            ++tested;
            vm.store(account, bytes32(STATE_SLOT), bytes32(st));
            bool routesToCore = st & (ANCHORED | UPGRADED | LOCK) == (ANCHORED | UPGRADED);
            bytes4 expected = routesToCore ? NoModule.selector : BadState.selector;
            _expectError(account, "", expected, "guarded state, empty body");
            _expectError(account, hex"01", expected, "guarded state, one certificate announced");
            assertEq(_slot(account, STATE_SLOT), st, "state changed");
            assertEq(_slot(account, PQ_ROOT_SLOT), 0, "root changed");
        }
        assertEq(tested, 14, "expected all fourteen forbidden flag combinations");
    }

    /// @notice With the guard satisfied the body reaches the checks contract, whose error crosses both frames
    /// unchanged. The call to the checks contract is counted on each state, in the recorded diff of that call.
    function test_cert_guardSatisfied_checksErrorPropagates() public {
        uint256[2] memory states = [ANCHORED, ANCHORED | MODE_PQ];
        for (uint256 i; i < states.length; ++i) {
            vm.store(account, bytes32(STATE_SLOT), bytes32(states[i]));
            _expectError(account, "", BadEncoding.selector, "empty body");
            _expectError(account, hex"00", BadEncoding.selector, "zero certificates");
            _expectError(account, hex"05", BadEncoding.selector, "five certificates");
            (bool ok, bytes memory ret, uint256 calls) = _checksCalls(account, SEL_PQ_CERT, hex"01");
            assertFalse(ok, "one certificate announced, none present: accepted");
            assertEq(ret, abi.encodePacked(BadEncoding.selector), "one certificate announced, none present");
            assertEq(calls, 1, "one certificate announced: the checks contract was not reached once");
            assertEq(_slot(account, STATE_SLOT), states[i], "state changed");
            assertEq(_slot(account, PQ_ROOT_SLOT), 0, "root changed");
        }
        // Control of the count: a cold double that answers the same error without asking the checks contract.
        // PUSH4 selector, PUSH0, MSTORE, PUSH1 4, PUSH1 28, REVERT: revert(BadEncoding()) whatever the input.
        vm.etch(COLD_ADDR, abi.encodePacked(hex"63", BadEncoding.selector, hex"5f526004601cfd"));
        (bool okDouble, bytes memory retDouble, uint256 callsDouble) = _checksCalls(account, SEL_PQ_CERT, hex"01");
        assertFalse(okDouble, "control: the double accepted");
        assertEq(retDouble, abi.encodePacked(BadEncoding.selector), "control: the double error");
        assertEq(callsDouble, 0, "control: the count sees a call the double never made");
    }

    /// @notice The creation hash is read from the frame itself, on every entry that reads it: any answer other than
    /// one word is BadState before the checks contract is reached.
    function test_cert_initHashRead_requiresExactlyOneWord() public {
        uint256[5] memory sizes = [uint256(0), 31, 33, 64, 96];
        bytes4[3] memory entries = [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND];
        for (uint256 e; e < entries.length; ++e) {
            // SEL_PQ_CERT reaches the checks contract with a bare count. SEL_CONFIG and SEL_UPDATE_SPEND parse the
            // curve opening, both signatures and the update fields first (and open the commitment against the state),
            // so they get a block that is grammatical up to a truncated candidate key, which the checks contract
            // rejects with BadEncoding. The same body and state are used for every frame of the entry: the wrong
            // sizes must stop at BadState before the checks contract even though the body would reach it.
            (bytes memory body, uint256 st) = _initHashBody(entries[e]);
            vm.store(PROXY_ADDR, bytes32(STATE_SLOT), bytes32(st));
            for (uint256 i; i < sizes.length; ++i) {
                address frame = address(new InitHashFrame(COLD_ADDR, sizes[i]));
                vm.store(frame, bytes32(STATE_SLOT), bytes32(st));
                (bool ok, bytes memory ret, uint256 calls) = _checksCalls(frame, entries[e], body);
                _assertBadState(ok, ret, "creation hash of a wrong size accepted");
                assertEq(calls, 0, "creation hash of a wrong size: the checks contract was reached");
            }
            // A frame that rejects initHash(): the proxy forwards the read to the cold runtime, which reverts.
            (bool okProxy, bytes memory retProxy, uint256 callsProxy) = _checksCalls(PROXY_ADDR, entries[e], body);
            _assertBadState(okProxy, retProxy, "reverting creation hash read accepted");
            assertEq(callsProxy, 0, "reverting creation hash read: the checks contract was reached");

            // Control: with one word the body goes on to the checks contract, which rejects the truncated body.
            address exact = address(new InitHashFrame(COLD_ADDR, 32));
            vm.store(exact, bytes32(STATE_SLOT), bytes32(st));
            (bool okExact, bytes memory retExact, uint256 callsExact) = _checksCalls(exact, entries[e], body);
            assertFalse(okExact, "control: one-word creation hash accepted a short body");
            assertEq(retExact, abi.encodePacked(BadEncoding.selector), "control: one-word creation hash");
            assertEq(callsExact, 1, "control: one-word creation hash did not reach the checks contract once");
        }
    }

    /// @dev The body (after the selector) and the state word that take `sel` past the creation hash read and into the
    /// checks contract, which rejects the body with BadEncoding. SEL_CONFIG and SEL_UPDATE_SPEND of GlauxCold parse,
    /// before they call the checks contract: the curve
    /// opening (header byte 0x04: n = 3, signing slots 0 and 1; two secp256k1 keys; the third slot hash; x), the
    /// commitment of that opening against the state (ROTATED and the high 192 bits), the two signatures and the update
    /// fields (op REPLACE, index 0, zero root, zero old and new salt). Then the checks contract opens the same block,
    /// compares x with the root and the old salt, and reads the candidate key at the end of the fields: one tail byte
    /// is a P-256 kind with no key material, BadEncoding. SEL_UPDATE_SPEND carries a count of blocks (one) first.
    function _initHashBody(bytes4 sel) private pure returns (bytes memory body, uint256 st) {
        if (sel == SEL_PQ_CERT) return (hex"01", ANCHORED);
        bytes32 x = GlauxCommit.commitX(bytes32(0), bytes32(0));
        bytes32[4] memory hashes;
        hashes[0] = keccak256(abi.encodePacked(uint8(3), bytes20(address(0xA1))));
        hashes[1] = keccak256(abi.encodePacked(uint8(3), bytes20(address(0xA2))));
        hashes[2] = keccak256("glaux.test.slot2");
        bytes32 c = GlauxCommit.commitC(3, hashes, x);
        st = ANCHORED | ROTATED | (uint256(c) & ~LOW64);
        body = abi.encodePacked(
            hex"04",
            uint8(3),
            bytes20(address(0xA1)),
            uint8(3),
            bytes20(address(0xA2)),
            hashes[2],
            x,
            new bytes(128), // two signatures: r and s, 32 bytes each
            hex"0100", // op = REPLACE, index = 0
            new bytes(96), // pqRoot, oldSalt, newSalt
            hex"01" // the candidate key, truncated after its kind
        );
        if (sel == SEL_UPDATE_SPEND) body = abi.encodePacked(hex"01", body);
    }

    // ------------------------------------------------------------------------------------------------- helpers

    function _call(address target, bytes memory tail) private returns (bool ok, bytes memory ret) {
        return _callSel(target, SEL_PQ_CERT, tail);
    }

    function _callSel(address target, bytes4 sel, bytes memory tail) private returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call(abi.encodePacked(sel, tail));
    }

    function _expectError(address target, bytes memory tail, bytes4 selector, string memory what) private {
        _expectErrorSel(target, SEL_PQ_CERT, tail, selector, what);
    }

    function _expectErrorSel(address target, bytes4 sel, bytes memory tail, bytes4 selector, string memory what)
        private
    {
        (bool ok, bytes memory ret) = _callSel(target, sel, tail);
        assertFalse(ok, what);
        assertEq(ret, abi.encodePacked(selector), what);
    }

    /// @dev `sel` and `tail` on `target`, recorded: the result and the number of STATICCALLs to the checks contract.
    function _checksCalls(address target, bytes4 sel, bytes memory tail)
        private
        returns (bool ok, bytes memory ret, uint256 calls)
    {
        vm.startStateDiffRecording();
        (ok, ret) = _callSel(target, sel, tail);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        for (uint256 i; i < d.length; ++i) {
            if (d[i].account == CHECKS_ADDR && d[i].kind == VmSafe.AccountAccessKind.StaticCall) ++calls;
        }
    }

    /// @dev `sel` and `tail` on the account, recorded: the account frame makes no CALL and no storage write survives.
    function _assertNoCallNorWrite(bytes4 sel, bytes memory tail, string memory what) private {
        vm.startStateDiffRecording();
        (bool ok,) = _callSel(account, sel, tail);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        assertFalse(ok, string.concat(what, ": the operation succeeded"));
        uint256 calls;
        uint256 writes;
        for (uint256 i; i < d.length; ++i) {
            if (d[i].kind == VmSafe.AccountAccessKind.Call && d[i].accessor == account) ++calls;
            for (uint256 j; j < d[i].storageAccesses.length; ++j) {
                if (d[i].storageAccesses[j].isWrite && !d[i].storageAccesses[j].reverted) ++writes;
            }
        }
        assertEq(calls, 0, string.concat(what, ": the account frame made a CALL"));
        assertEq(writes, 0, string.concat(what, ": a storage write survived"));
    }

    /// @dev The entries of the closed list of spec §5.1 that the cold runtime of this build serves.
    function _served() private pure returns (bytes4[8] memory) {
        return [SEL_PQ_CERT, SEL_CONFIG, SEL_UPDATE_SPEND, SEL_INIT, SEL_MIGRA, SEL_PQ_MODULE, SEL_UPGRADE, SEL_PUBLISH];
    }

    function _isServed(bytes4 sel) private pure returns (bool) {
        return sel == SEL_PQ_CERT || sel == SEL_CONFIG || sel == SEL_UPDATE_SPEND || sel == SEL_INIT || sel == SEL_MIGRA
            || sel == SEL_PQ_MODULE || sel == SEL_UPGRADE || sel == SEL_PUBLISH;
    }

    /// @dev `len` bytes of a reply carrying a spendable staged state (`ANCHORED`, root 0, cursor 36) with `first` in
    /// word 0: if the helper accepts a malformed shape on `SEL_UPDATE_SPEND`, the final spend rejects with its own
    /// error instead of `BadState`.
    function _shapedReply(uint256 first, uint256 len) private pure returns (bytes memory out) {
        bytes memory base = abi.encode(first, ANCHORED, bytes32(0), uint256(36));
        out = new bytes(len);
        uint256 n = len < base.length ? len : base.length;
        for (uint256 i; i < n; ++i) {
            out[i] = base[i];
        }
    }

    function _assertBadState(bool ok, bytes memory ret, string memory what) private pure {
        assertFalse(ok, what);
        assertEq(ret, abi.encodePacked(BadState.selector), what);
    }

    /// @dev `length` bytes whose leading word, as far as it fits, is `first`.
    function _reply(uint256 first, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        bytes32 word = bytes32(first);
        for (uint256 i; i < length && i < 32; ++i) {
            out[i] = word[i];
        }
    }

    function _noise(uint256 length, uint256 seed) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = bytes1(keccak256(abi.encode(seed, i)));
        }
    }

    function _slot(address target, uint256 slot) private view returns (uint256) {
        return uint256(vm.load(target, bytes32(slot)));
    }
}
