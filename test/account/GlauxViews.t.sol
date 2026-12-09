// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, GlauxGen, EHashOpening, EOpening, ESig, Rng} from "../lib/GlauxEncoder.sol";

/// @notice Value semantics under spec §5.9 and §5.10. The receive hooks credit incoming value. The closed
/// list of entries that reject value includes the nonpayable ERC-1271 check, the views and tokensReceived.
/// @dev Every expected view result is computed from the words this file writes with vm.store, never from the
/// source under test. isValidSignature is exercised only with a malformed signature, whose answer is the negative
/// magic in every state (§7.2, lines 1791-1794); valid 1271 signatures belong to the wrapper tests.
contract GlauxViewsTest is GlauxTestBase {
    // Account states used across the tests. UNKNOWN runs only on the first four: with MODE_PQ a module may be
    // installed, and UPGRADED belongs to a channel whose dispatch is not specified yet.
    uint256 private constant K_ZERO = 0;
    uint256 private constant K_ANCHORED = 1;
    uint256 private constant K_LOCK = 2;
    uint256 private constant K_BORN = 3;
    uint256 private constant K_MODE_PQ = 4;
    uint256 private constant K_UPGRADED = 5;
    uint256 private constant K_COUNT = 6;
    uint256 private constant K_UNKNOWN_COUNT = 4;

    /// @dev Number of entries returned by _closedListCalls().
    uint256 private constant CLOSED_LIST_LEN = 9;

    /// @dev Lengths of the ordinary prefix and of the tail in the decodeValidation entry of _closedListCalls().
    uint256 private dvPrefixLen;
    uint256 private dvTailLen;

    // ================================================================================== views: raw slot words

    /// @notice Before initialization every view answers: state and pqRoot are zero words, module() is 96 zero bytes,
    /// initHash() is the hash of the clone creation code (spec §5.4, line 1046; §5.10, lines 1397-1398).
    function test_VIEWS_uninitializedClone_rawZeroWords() public {
        (address acct,) = freshClone();
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.state, ())), abi.encode(uint256(0)), "state");
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.pqRoot, ())), abi.encode(bytes32(0)), "pqRoot");
        assertEq(
            _readView(acct, abi.encodeCall(IGlauxAccount.module, ())),
            abi.encode(address(0), uint32(0), bytes32(0)),
            "module"
        );
        assertEq(
            _readView(acct, abi.encodeCall(IGlauxAccount.initHash, ())), abi.encode(initHashOf(IMPL_ADDR)), "initHash"
        );
    }

    /// @notice state() returns the whole state word of a forged anchor (spec §5.4, lines 1015-1026; §5.10, line
    /// 1398).
    function test_VIEWS_state_forgedAnchor_rawWord() public {
        (address acct, bytes32 c) = freshClone();
        forgeAnchor(acct, c, nextWord(), 7);
        uint256 expected = ANCHORED | ROTATED | (uint256(c) & ~LOW64) | (uint256(7) << 40);
        assertEq(stateOf(acct), expected, "setup: forged word");
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.state, ())), abi.encode(expected), "state()");
    }

    /// @notice state() returns the stored word for any counters (updateNonce 0 included, the value initialize leaves)
    /// and any of LOCK, MODE_PQ and UPGRADED: it is a read of STATE_SLOT, not a decoding of selected fields (spec
    /// §5.4, lines 1015-1026; §5.10, line 1398).
    function testFuzz_VIEWS_state_returnsStoredWord(bytes32 seed, uint40 nonce, uint16 updateNonce, uint8 flags)
        public
    {
        reseed(seed);
        (address acct, bytes32 c) = freshClone();
        forgeAnchor(acct, c, nextWord(), updateNonce);
        _setNonce(acct, nonce);
        uint256 bits = _flagBits(flags);
        if (bits != 0) orState(acct, bits);
        uint256 expected =
            ANCHORED | ROTATED | (uint256(c) & ~LOW64) | (uint256(updateNonce) << 40) | uint256(nonce) | bits;
        assertEq(stateOf(acct), expected, "setup: stored word");
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.state, ())), abi.encode(expected), "state()");
    }

    /// @notice On a just-born account, for every n and every m from 0 to 4, state() is the word initialize writes,
    /// withCommitment(ANCHORED, c), and pqRoot() is the root of the birth opening, zero for m = 0 (spec §5.4,
    /// lines 1042 and 1047; §5.8, step 8, line 1267; §5.10, line 1398).
    function test_VIEWS_bornAccount_stateAndPqRoot() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 m = 0; m <= 4; m++) {
                EHashOpening memory h = randomBirthOpening(n, m);
                (address acct, bytes32 c) = bornClone(h);
                bytes memory st = _readView(acct, abi.encodeCall(IGlauxAccount.state, ()));
                assertEq(st, abi.encode(ANCHORED | ROTATED | ((uint256(c) >> 64) << 64)), "state() of a born account");
                bytes memory root = _readView(acct, abi.encodeCall(IGlauxAccount.pqRoot, ()));
                assertEq(root, abi.encode(rootOf(h)), "pqRoot() of a born account");
                if (m == 0) assertEq(root, abi.encode(bytes32(0)), "m = 0: pqRoot() is not zero");
            }
        }
    }

    /// @notice pqRoot() returns the full 256-bit word of PQ_ROOT_SLOT, with its first and last bytes intact
    /// (spec §5.3, line 989; §5.10, line 1398).
    function test_VIEWS_pqRoot_fullWord() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct, bytes32 c) = anchoredClone(h, 1);
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.pqRoot, ())), abi.encode(rootOf(h)), "opening root");

        bytes32 wide = bytes32(uint256(keccak256("glaux.views.wide")) | (uint256(0xff) << 248) | 0xff);
        forgeAnchor(acct, c, wide, 1);
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.pqRoot, ())), abi.encode(wide), "wide root");
    }

    /// @notice pqRoot() equals the stored root for any non-zero root (spec §5.3, line 989; §5.10, line 1398).
    function testFuzz_VIEWS_pqRoot_returnsStoredWord(bytes32 seed, bytes32 root) public {
        vm.assume(root != bytes32(0));
        reseed(seed);
        (address acct, bytes32 c) = freshClone();
        forgeAnchor(acct, c, root, 1);
        assertEq(_readView(acct, abi.encodeCall(IGlauxAccount.pqRoot, ())), abi.encode(root), "pqRoot()");
    }

    /// @notice module() returns exactly three words: the address from bits 0-159 and the epoch from bits 160-191 of
    /// MODULE_SLOT, then MODULE_HASH_SLOT (spec §5.4, lines 1057-1059; return tuple (address, uint32, bytes32)).
    /// @dev The extreme values catch a field read with the wrong width or offset.
    function test_VIEWS_module_threeWords() public {
        address acct = _account(K_MODE_PQ);
        _checkModule(acct, MODULE, 1, keccak256("glaux.views.module"));
        _checkModule(acct, address(type(uint160).max), type(uint32).max, bytes32(type(uint256).max));
        _checkModule(acct, address(uint160(1)), 0x80000001, bytes32(uint256(1)));
    }

    /// @notice module() decodes any address and epoch packed in MODULE_SLOT and any word in MODULE_HASH_SLOT
    /// (spec §5.4, lines 1057-1059).
    function testFuzz_VIEWS_module_returnsStoredSlots(bytes32 seed, address moduleAddr, uint32 epoch, bytes32 hash)
        public
    {
        reseed(seed);
        address acct = _account(K_MODE_PQ);
        _checkModule(acct, moduleAddr, epoch, hash);
    }

    /// @notice initHash() is keccak256(cloneInitCode(IMPL_ADDR)) on the implementation and on clones in every
    /// state, and does not depend on the account storage (spec §5.1, lines 918-924).
    function test_VIEWS_initHash_cloneRecipeHash_anyState() public {
        bytes memory expected = abi.encode(initHashOf(IMPL_ADDR));
        bytes memory data = abi.encodeCall(IGlauxAccount.initHash, ());
        assertEq(_readView(IMPL_ADDR, data), expected, "implementation");
        for (uint256 k = 0; k < K_COUNT; k++) {
            assertEq(_readView(_account(k), data), expected, string.concat("state kind ", vm.toString(k)));
        }
    }

    // ============================================== value rule: STATICCALL and value 0 give the same semantics

    /// @notice For every entry of the closed list and every account state, a STATICCALL and a CALL with value 0 both
    /// succeed with the same bytes, equal to the stored words, to the negative 1271 magic for a malformed signature
    /// and to the split of an ordinary signature for decodeValidation mode 0 (spec §5.10, lines
    /// 1404-1406; call value, lines 2836-2837).
    function test_R5_closedList_staticcallAndValueZero_sameResult_anyState() public {
        for (uint256 k = 0; k < K_COUNT; k++) {
            address acct = _account(k);
            bytes[] memory d = _closedListCalls();
            for (uint256 i = 0; i < CLOSED_LIST_LEN; i++) {
                assertEq(
                    _readView(acct, d[i]),
                    _expectedClosedList(acct, i),
                    string.concat("state kind ", vm.toString(k), ", entry ", vm.toString(i))
                );
            }
        }
    }

    /// @notice supportsInterface answers true for the three announced ids and false otherwise, both by STATICCALL and
    /// by CALL with value 0 (spec §5.9, lines 1379-1380).
    function test_R5_supportsInterface_staticcallAndValueZero() public {
        address acct = _account(K_ANCHORED);
        bytes4[3] memory yes = [IID_ERC165, IID_ERC721_RECEIVER, IID_ERC1155_RECEIVER];
        for (uint256 i = 0; i < 3; i++) {
            assertEq(_readView(acct, _supports(yes[i])), abi.encode(true), "announced id");
        }
        bytes4[5] memory no = [SEL_TOKENS_RECEIVED, bytes4(0xffffffff), bytes4(0), ERC1155_MAGIC, ERC1155_BATCH_MAGIC];
        for (uint256 i = 0; i < 5; i++) {
            assertEq(_readView(acct, _supports(no[i])), abi.encode(false), "id not announced");
        }
    }

    /// @notice tokensReceived is empty and pure: STATICCALL and CALL with value 0 succeed with empty returndata,
    /// no log and no write (spec §5.9, line 1379; §5.10, lines 1404-1406).
    function test_R5_tokensReceived_staticcallAndValueZero_emptySuccess() public {
        for (uint256 k = 0; k < K_COUNT; k++) {
            _assertTokensReceivedEmpty(_account(k));
        }
    }

    // ============================================= value rule: CALL with value > 0 reverts empty (closed list)

    /// @notice state() with CALL and value > 0 reverts with empty data, no write, no log, balances unchanged
    /// (spec §5.10, lines 1404-1408).
    function test_R5_state_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(abi.encodeCall(IGlauxAccount.state, ()));
    }

    /// @notice module() with CALL and value > 0 reverts with empty data, also with a module stored (spec §5.10,
    /// lines 1404-1408).
    function test_R5_module_callWithValue_revertsEmpty() public {
        bytes memory data = abi.encodeCall(IGlauxAccount.module, ());
        _valueRevertOnTwoStates(data);
        address acct = _account(K_MODE_PQ);
        _assertValueReverts(acct, 1, data);
        _assertValueReverts(acct, 1 ether, data);
    }

    /// @notice initHash() with CALL and value > 0 reverts with empty data (spec §5.10, lines 1404-1408).
    function test_R5_initHash_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(abi.encodeCall(IGlauxAccount.initHash, ()));
    }

    /// @notice pqRoot() with CALL and value > 0 reverts with empty data (spec §5.10, lines 1404-1408).
    function test_R5_pqRoot_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(abi.encodeCall(IGlauxAccount.pqRoot, ()));
    }

    /// @notice supportsInterface with CALL and value > 0 reverts with empty data, for announced and unannounced ids
    /// alike (spec §5.10, lines 1404-1408).
    function test_R5_supportsInterface_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(_supports(IID_ERC165));
        _valueRevertOnTwoStates(_supports(IID_ERC721_RECEIVER));
        _valueRevertOnTwoStates(_supports(IID_ERC1155_RECEIVER));
        _valueRevertOnTwoStates(_supports(SEL_TOKENS_RECEIVED));
        _valueRevertOnTwoStates(_supports(bytes4(0xffffffff)));
    }

    /// @notice tokensReceived with CALL and value > 0 reverts with empty data (spec §5.9, line 1379; 5.10, lines
    /// 1404-1408).
    function test_R5_tokensReceived_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(_tokensReceivedData());
    }

    /// @notice isValidSignature with CALL and value > 0 reverts with empty data (spec §5.10, lines 1404-1408).
    function test_R5_isValidSignature_callWithValue_revertsEmpty() public {
        _valueRevertOnTwoStates(_isValidSignatureData());
    }

    /// @notice decodeValidation with CALL and value > 0 reverts with empty data (spec §5.10, lines 1404-1408;
    /// call value, §11.1, lines 2836-2837), on a well-formed mode-0 call that succeeds without value.
    function test_R5_decodeValidation_callWithValue_revertsEmpty() public {
        (bytes memory sig,,) = _splitInput(nextWord(), 33);
        _valueRevertOnTwoStates(_dv(0, "", sig, nextWord()));
    }

    /// @notice The value rule comes before the decoder's own domain: with value > 0, every mode, a non-empty callData
    /// and any state give the empty revert, never BadEncoding or BadState (spec §5.10, lines 1404-1407).
    function test_R5_decodeValidation_callWithValue_anyMode_revertsEmpty() public {
        uint8[6] memory modes = [0, 1, 2, 3, 128, 255];
        for (uint256 k = 0; k < K_COUNT; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < modes.length; i++) {
                bytes memory data = _dv(modes[i], abi.encodePacked(nextWord()), abi.encodePacked(nextWord()), 0);
                uint256[4] memory before = snapshotSlots(acct);
                vm.recordLogs();
                expectRevertExactKeepsBalances(acct, 1 ether, data, "");
                assertNoLogs(vm.getRecordedLogs());
                assertSlotsUnchanged(acct, before);
            }
        }
    }

    /// @notice Every entry of the closed list, in every account state, with any positive value: empty revert, no write,
    /// no log, both balances unchanged (spec §5.10, lines 1403-1408).
    function testFuzz_R5_closedList_callWithValue_revertsEmpty(bytes32 seed, uint256 value, uint256 kind) public {
        reseed(seed);
        value = bound(value, 1, 100 ether);
        address acct = _account(bound(kind, 0, K_COUNT - 1));
        vm.deal(acct, uint256(nextWord()) % 10 ether);
        bytes[] memory d = _closedListCalls();
        for (uint256 i = 0; i < CLOSED_LIST_LEN; i++) {
            _assertValueReverts(acct, value, d[i]);
        }
    }

    /// @notice The revert for value comes before any step: the account storage is neither read nor written
    /// (spec §5.10, lines 1404-1407; the dispatch rules, R5).
    function test_R5_closedList_callWithValue_noStorageAccess() public {
        address acct = _account(K_MODE_PQ);
        bytes[] memory d = _closedListCalls();
        for (uint256 i = 0; i < CLOSED_LIST_LEN; i++) {
            startDiff();
            expectRevertEmpty(acct, 1, d[i]);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(_storageAccessesOf(a, acct), 0, string.concat("storage accessed, entry ", vm.toString(i)));
        }
    }

    // ============================================================ decodeValidation: its own domain, no effects

    /// @notice Mode 0 splits an ordinary signature in any state, before reading it: it returns (end of the ordinary
    /// prefix, length of the rest, 0), by STATICCALL and by CALL with value 0, with no write and no log (spec
    /// §7.2, lines 1739-1742; §5.10, lines 1390-1391; §5.6, line 1143).
    function testFuzz_DV_mode0_splitsOrdinaryPrefix_anyState(bytes32 seed, uint256 kind, uint256 tailLen) public {
        reseed(seed);
        address acct = _account(bound(kind, 0, K_COUNT - 1));
        (bytes memory sig, uint256 prefixLen, uint256 tail) = _splitInput(nextWord(), bound(tailLen, 0, 600));
        bytes memory data = _dv(0, "", sig, nextWord());
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        bytes memory ret = _readView(acct, data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(ret, abi.encode(prefixLen, tail, uint256(0)), "mode 0 split");
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "decoder wrote to the account");
        assertSlotsUnchanged(acct, before);
    }

    /// @notice Mode 0 with an ordinary prefix one byte short, or with an empty signature, is a grammar error:
    /// exactly BadEncoding (spec §7.2, lines 1739-1741; §5.6, lines 1084-1085).
    function test_DV_mode0_truncatedPrefix_BadEncoding() public {
        for (uint256 k = 0; k < K_COUNT; k++) {
            address acct = _account(k);
            (bytes memory sig,,) = _splitInput(nextWord(), 0);
            _assertDecoderRejects(acct, _dv(0, "", GlauxEncoder.prefix(sig, sig.length - 1), 0), errBadEncoding());
            _assertDecoderRejects(acct, _dv(0, "", "", 0), errBadEncoding());
        }
    }

    /// @notice A mode outside {0, 1, 2} is exactly BadEncoding in every state, whatever the other arguments (spec
    /// r2.8 §7.2, line 1739; §7.3, line 1881).
    function test_DV_modeOutOfDomain_BadEncoding_anyState() public {
        uint8[5] memory modes = [3, 4, 127, 128, 255];
        for (uint256 k = 0; k < K_COUNT; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < modes.length; i++) {
                _assertDecoderRejects(acct, _dv(modes[i], "", "", 0), errBadEncoding());
                (bytes memory sig,,) = _splitInput(nextWord(), 0);
                bytes memory data = _dv(modes[i], abi.encodePacked(nextWord()), sig, nextWord());
                _assertDecoderRejects(acct, data, errBadEncoding());
            }
        }
    }

    /// @notice The same for any mode from 3 to 255, any callData, any signature and any state (spec §7.3, line
    /// 1881).
    function testFuzz_DV_modeOutOfDomain_BadEncoding(
        bytes32 seed,
        uint8 mode,
        uint256 kind,
        bytes memory callData,
        bytes memory signature,
        bytes32 digest
    ) public {
        reseed(seed);
        mode = uint8(bound(mode, 3, 255));
        address acct = _account(bound(kind, 0, K_COUNT - 1));
        _assertDecoderRejects(acct, _dv(mode, callData, signature, digest), errBadEncoding());
    }

    /// @notice Modes 1 and 2 on an account that is not operational, state zero, MODE_PQ or UPGRADED, are exactly
    /// BadState, before any parsing: a well-formed and a malformed input give the same error (spec §7.2,
    /// lines 1743-1744; §7.3, lines 1881-1882; §5.4, lines 1043-1046).
    function test_DV_mode1And2_notOperational_BadState() public {
        uint256[3] memory kinds = [K_ZERO, K_MODE_PQ, K_UPGRADED];
        for (uint256 k = 0; k < kinds.length; k++) {
            address acct = _account(kinds[k]);
            (bytes memory sig,,) = _splitInput(nextWord(), 0);
            bytes memory exec = GlauxEncoder.opExec4337(nextWord(), 0, GlauxGen.makeCalls(_rngCopy(), 1));
            _assertDecoderRejects(acct, _dv(1, exec, sig, nextWord()), errBadState());
            _assertDecoderRejects(acct, _dv(1, abi.encodePacked(nextWord()), hex"00", 0), errBadState());
            _assertDecoderRejects(acct, _dv(2, "", sig, nextWord()), errBadState());
            _assertDecoderRejects(acct, _dv(2, abi.encodePacked(nextWord()), "", 0), errBadState());
        }
    }

    /// @notice Mode 1 with LOCK on is exactly BadState (spec §7.2, line 1746; §7.3, line 1882).
    function test_DV_mode1_lock_BadState() public {
        address acct = _account(K_LOCK);
        (bytes memory sig,,) = _splitInput(nextWord(), 0);
        bytes memory exec = GlauxEncoder.opExec4337(nextWord(), 0, GlauxGen.makeCalls(_rngCopy(), 1));
        _assertDecoderRejects(acct, _dv(1, exec, sig, nextWord()), errBadState());
        _assertDecoderRejects(acct, _dv(1, "", "", 0), errBadState());
    }

    /// @notice Mode 2 with a non-empty callData on an operational account is exactly BadEncoding; LOCK is not read
    /// by mode 2 (spec §7.2, lines 1758-1759; §7.3, line 1881).
    function test_DV_mode2_nonEmptyCallData_BadEncoding() public {
        uint256[3] memory kinds = [K_ANCHORED, K_BORN, K_LOCK];
        uint256[3] memory lens = [uint256(1), 32, 293];
        for (uint256 k = 0; k < kinds.length; k++) {
            address acct = _account(kinds[k]);
            for (uint256 i = 0; i < lens.length; i++) {
                (bytes memory sig,,) = _splitInput(nextWord(), 0);
                bytes memory callData = _randBytes(lens[i]);
                _assertDecoderRejects(acct, _dv(2, callData, sig, nextWord()), errBadEncoding());
            }
        }
    }

    /// @notice ABI calldata of decodeValidation that is malformed (selector alone, truncated head, truncated tail,
    /// offset beyond calldatasize) reverts in the dispatcher, with no write and balances unchanged (spec §7.3,
    /// lines 1883-1885). The spec fixes no revert data for this case: only the failure and the absence of effects
    /// are checked.
    function test_DV_malformedAbi_revertsWithoutEffects() public {
        bytes memory full = _dv(0, "", "", 0);
        bytes[] memory bad = new bytes[](4);
        bad[0] = abi.encodePacked(SEL_DECODE_VALIDATION);
        bad[1] = GlauxEncoder.prefix(full, 4 + 3 * 32);
        bad[2] = GlauxEncoder.prefix(full, full.length - 1);
        // The callData offset (second head word) points far beyond calldatasize.
        bad[3] = abi.encodePacked(SEL_DECODE_VALIDATION, uint256(0), uint256(1 << 40), uint256(0x80), bytes32(0));
        for (uint256 k = 0; k < K_COUNT; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < bad.length; i++) {
                _assertMalformedAbiFails(acct, bad[i], i);
            }
        }
    }

    // ===================================================================== receive hooks accept and credit value

    /// @notice onERC721Received returns exactly the 32-byte magic with value 0 and > 0 and credits the value
    /// (spec §5.9, lines 1378-1381; §5.10, lines 1399-1407).
    function test_F21_HOOKS_onERC721Received_valueZeroAndPositive_magicCredited() public {
        _hookAllValues(0);
    }

    /// @notice onERC1155Received: as above with 0xf23a6e61 (spec §5.9, lines 1378-1381; §5.10, lines 1399-1407).
    function test_F21_HOOKS_onERC1155Received_valueZeroAndPositive_magicCredited() public {
        _hookAllValues(1);
    }

    /// @notice onERC1155BatchReceived: as above with 0xbc197c81 (spec §5.9, lines 1378-1381; §5.10, lines
    /// 1399-1407).
    function test_F21_HOOKS_onERC1155BatchReceived_valueZeroAndPositive_magicCredited() public {
        _hookAllValues(2);
    }

    /// @notice Any hook, any state (LOCK and UPGRADED included: the value rule holds with UPGRADED on), any value and
    /// any prior balance: the magic, the value added to the balance, no write, no log (spec §5.9, lines 1378-1381;
    /// §5.10, lines 1399-1407).
    function testFuzz_F21_HOOKS_hooks_valueCredited_anyState(bytes32 seed, uint256 value, uint256 kind, uint8 which)
        public
    {
        reseed(seed);
        value = bound(value, 0, 100 ether);
        address acct = _account(bound(kind, 0, K_COUNT - 1));
        vm.deal(acct, uint256(nextWord()) % 10 ether);
        (bytes[] memory d, bytes4[] memory magic) = _hookCalls();
        uint256 i = which % 3;
        _assertHookCredited(acct, value, d[i], magic[i]);
    }

    // =============================================================== UNKNOWN with value 0 and value > 0

    /// @notice An unknown selector with value > 0 passes the state guard first: outside active PQ mode it reverts with
    /// exactly NoModule(), the value is not credited, no write, no log and no call beyond the clone's DELEGATECALL to
    /// the implementation (spec §5.9; §5.10; unknown selector). Empty calldata, the plain value transfer, is still
    /// credited by the clone runtime without entering the implementation.
    function test_UNKNOWN_1_fixedSelectors_valuePositive_NoModule() public {
        bytes4[3] memory sels = [bytes4(0), bytes4(0xffffffff), bytes4(0xdeadbeef)];
        for (uint256 k = 0; k < K_UNKNOWN_COUNT; k++) {
            address acct = _account(k);
            for (uint256 s = 0; s < 3; s++) {
                assertFalse(isKnown(sels[s]), "setup: selector is known");
                _assertUnknownNoModuleWithValue(acct, 1, abi.encodePacked(sels[s]));
                _assertUnknownNoModuleWithValue(acct, 1 ether, abi.encodePacked(sels[s], nextWord()));
            }
            _assertPlainTransferCredited(acct, 1 ether);
        }
    }

    /// @notice The same selectors with value 0 revert with exactly NoModule() before MIGRA, nothing changed
    /// (spec §5.9, lines 1382-1383; unknown selector, lines 2823-2826).
    function test_UNKNOWN_3_fixedSelectors_valueZero_NoModule() public {
        bytes4[3] memory sels = [bytes4(0), bytes4(0xffffffff), bytes4(0xdeadbeef)];
        for (uint256 k = 0; k < K_UNKNOWN_COUNT; k++) {
            address acct = _account(k);
            for (uint256 s = 0; s < 3; s++) {
                assertFalse(isKnown(sels[s]), "setup: selector is known");
                _assertUnknownNoModule(acct, abi.encodePacked(sels[s]));
                _assertUnknownNoModule(acct, abi.encodePacked(sels[s], nextWord()));
            }
        }
    }

    /// @notice Calldata of 1-3 bytes, including prefixes of known selectors, with value > 0 reverts with exactly
    /// NoModule() and is not credited (spec §5.9; short calldata).
    function test_UNKNOWN_1_shortCalldata_valuePositive_NoModule() public {
        bytes[] memory shorts = _shortCalldata();
        for (uint256 k = 0; k < K_UNKNOWN_COUNT; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < shorts.length; i++) {
                _assertUnknownNoModuleWithValue(acct, 1 + i, shorts[i]);
            }
        }
    }

    /// @notice Calldata of 1-3 bytes with value 0 reverts with exactly NoModule() (spec §5.9, line 1383; short calldata,
    /// line 2827).
    function test_UNKNOWN_3_shortCalldata_valueZero_NoModule() public {
        bytes[] memory shorts = _shortCalldata();
        for (uint256 k = 0; k < K_UNKNOWN_COUNT; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < shorts.length; i++) {
                _assertUnknownNoModule(acct, shorts[i]);
            }
        }
    }

    /// @notice Any unknown selector with any tail and any positive value reverts with exactly NoModule(), whatever the
    /// prior balance, and the value is not credited (spec §5.9; §5.10; unknown selector).
    function testFuzz_UNKNOWN_1_valuePositive_NoModule(
        bytes32 seed,
        bytes4 sel,
        bytes memory tail,
        uint256 value,
        uint256 kind
    ) public {
        vm.assume(!isKnown(sel));
        reseed(seed);
        value = bound(value, 1, 100 ether);
        address acct = _account(bound(kind, 0, K_UNKNOWN_COUNT - 1));
        vm.deal(acct, uint256(nextWord()) % 10 ether);
        _assertUnknownNoModuleWithValue(acct, value, abi.encodePacked(sel, tail));
    }

    /// @notice Any unknown selector with any tail and value 0 reverts with exactly NoModule() (spec §5.9, lines
    /// 1382-1383; unknown selector, lines 2823-2826).
    function testFuzz_UNKNOWN_3_valueZero_NoModule(bytes32 seed, bytes4 sel, bytes memory tail, uint256 kind) public {
        vm.assume(!isKnown(sel));
        reseed(seed);
        address acct = _account(bound(kind, 0, K_UNKNOWN_COUNT - 1));
        _assertUnknownNoModule(acct, abi.encodePacked(sel, tail));
    }

    /// @notice Random calldata of 1-3 bytes reverts with exactly NoModule() with value 0 and with value > 0 (spec
    /// §5.9; short calldata).
    function testFuzz_UNKNOWN_3_shortCalldata_valueZeroAndPositive_NoModule(
        bytes32 seed,
        bytes3 raw,
        uint256 len,
        uint256 value,
        uint256 kind
    ) public {
        reseed(seed);
        len = bound(len, 1, 3);
        value = bound(value, 1, 100 ether);
        address acct = _account(bound(kind, 0, K_UNKNOWN_COUNT - 1));
        bytes memory data = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            data[i] = raw[i];
        }
        _assertUnknownNoModule(acct, data);
        _assertUnknownNoModuleWithValue(acct, value, data);
    }

    // ================================================================================================ helpers

    /// @dev An account in state `kind`. The anchored kinds use a reachable forged shape (reachableAnchoredClone:
    /// just born or after curve changes); K_BORN is always the word initialize leaves, with m from 0 to 4. MODE_PQ
    /// also gets a module stored, as after MIGRA, so that module() is not trivially zero. LOCK and UPGRADED are
    /// forced only to show that the property holds in any state.
    function _account(uint256 kind) private returns (address acct) {
        require(kind < K_COUNT, "_account: unknown kind");
        if (kind == K_ZERO) {
            (acct,) = freshClone();
            return acct;
        }
        if (kind == K_BORN) {
            uint256 r = uint256(nextWord());
            (acct,) = bornClone(randomBirthOpening(uint8(3 + (r & 1)), uint8((r >> 8) % 5)));
            return acct;
        }
        (acct,) = reachableAnchoredClone();
        if (kind == K_LOCK) {
            orState(acct, LOCK);
        } else if (kind == K_MODE_PQ) {
            orState(acct, MODE_PQ);
            _storeModule(acct, MODULE, 1, keccak256("glaux.views.module.hash"));
        } else if (kind == K_UPGRADED) {
            orState(acct, UPGRADED);
        }
    }

    /// @dev Writes the nonce field [0,40) of a word whose nonce is zero.
    function _setNonce(address acct, uint40 nonce) private {
        require((stateOf(acct) & (2 ** 40 - 1)) == 0, "_setNonce: nonce already set");
        vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | uint256(nonce)));
    }

    function _flagBits(uint8 flags) private pure returns (uint256 bits) {
        if ((flags & 1) != 0) bits |= LOCK;
        if ((flags & 2) != 0) bits |= MODE_PQ;
        if ((flags & 4) != 0) bits |= UPGRADED;
    }

    /// @dev MODULE_SLOT = address (bits 0-159) | moduleEpoch (bits 160-191); MODULE_HASH_SLOT = hash (spec §5.4,
    /// lines 1057-1059).
    function _storeModule(address acct, address moduleAddr, uint32 epoch, bytes32 hash) private {
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(moduleAddr)) | (uint256(epoch) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), hash);
    }

    function _checkModule(address acct, address moduleAddr, uint32 epoch, bytes32 hash) private {
        _storeModule(acct, moduleAddr, epoch, hash);
        bytes memory ret = _readView(acct, abi.encodeCall(IGlauxAccount.module, ()));
        assertEq(ret.length, 96, "module() is not 96 bytes");
        assertEq(ret, abi.encode(moduleAddr, epoch, hash), "module()");
    }

    /// @dev Reads `data` by STATICCALL and by CALL with value 0; both must succeed with the same bytes, and the CALL
    /// must leave the balances unchanged.
    function _readView(address target, bytes memory data) private returns (bytes memory) {
        (bool ok, bytes memory viaStatic) = staticRaw(target, data);
        assertTrue(ok, "STATICCALL failed");
        uint256 targetBefore = target.balance;
        uint256 selfBefore = address(this).balance;
        bytes memory viaCall = callOkValue(target, 0, data);
        assertEq(viaCall, viaStatic, "CALL with value 0 differs from STATICCALL");
        assertEq(target.balance, targetBefore, "target balance changed");
        assertEq(address(this).balance, selfBefore, "caller balance changed");
        return viaStatic;
    }

    function _supports(bytes4 id) private pure returns (bytes memory) {
        return abi.encodeCall(IGlauxAccount.supportsInterface, (id));
    }

    function _randAddr() private returns (address) {
        return address(uint160(uint256(nextWord())));
    }

    function _tokensReceivedData() private returns (bytes memory) {
        return abi.encodeCall(
            IGlauxAccount.tokensReceived,
            (_randAddr(), _randAddr(), _randAddr(), uint256(nextWord()), abi.encodePacked(nextWord()), bytes(""))
        );
    }

    /// @dev The closed list of spec §5.10 (lines 1404-1406), in a fixed order (see _expectedClosedList).
    /// isValidSignature gets a malformed signature, decodeValidation a well-formed mode-0 split.
    function _closedListCalls() private returns (bytes[] memory d) {
        d = new bytes[](CLOSED_LIST_LEN);
        d[0] = abi.encodeCall(IGlauxAccount.state, ());
        d[1] = abi.encodeCall(IGlauxAccount.module, ());
        d[2] = abi.encodeCall(IGlauxAccount.initHash, ());
        d[3] = abi.encodeCall(IGlauxAccount.pqRoot, ());
        d[4] = _supports(IID_ERC165);
        d[5] = _supports(bytes4(0xffffffff));
        d[6] = _tokensReceivedData();
        d[7] = _isValidSignatureData();
        (bytes memory sig, uint256 prefixLen, uint256 tailLen) = _splitInput(nextWord(), 40);
        d[8] = _dv(0, "", sig, nextWord());
        dvPrefixLen = prefixLen;
        dvTailLen = tailLen;
        require(bytes4(d[7]) == SEL_IS_VALID_SIGNATURE && bytes4(d[8]) == SEL_DECODE_VALIDATION, "selector mismatch");
        require(bytes4(d[0]) == SEL_STATE && bytes4(d[1]) == SEL_MODULE, "selector mismatch");
        require(bytes4(d[2]) == SEL_INIT_HASH && bytes4(d[3]) == SEL_PQ_ROOT, "selector mismatch");
        require(bytes4(d[4]) == SEL_SUPPORTS_INTERFACE && bytes4(d[6]) == SEL_TOKENS_RECEIVED, "selector mismatch");
    }

    /// @dev Expected result of entry `i` of _closedListCalls(), from the stored slot words.
    function _expectedClosedList(address acct, uint256 i) private view returns (bytes memory) {
        if (i == 0) return abi.encode(stateOf(acct));
        if (i == 1) {
            uint256 w = moduleWordOf(acct);
            return abi.encode(address(uint160(w)), uint32(w >> 160), moduleHashOf(acct));
        }
        if (i == 2) return abi.encode(initHashOf(IMPL_ADDR));
        if (i == 3) return abi.encode(pqRootOf(acct));
        if (i == 4) return abi.encode(true);
        if (i == 5) return abi.encode(false);
        if (i == 6) return "";
        // A malformed signature is the negative magic in every state (spec §7.2, lines 1791-1794).
        if (i == 7) return abi.encode(bytes4(0xffffffff));
        return abi.encode(dvPrefixLen, dvTailLen, uint256(0));
    }

    /// @dev isValidSignature with a random hash and a 3-byte signature, too short for any ordinary prefix.
    function _isValidSignatureData() private returns (bytes memory) {
        return abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), abi.encodePacked(bytes3(nextWord()))));
    }

    function _dv(uint8 mode, bytes memory callData, bytes memory signature, bytes32 digest)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IGlauxAccount.decodeValidation, (mode, callData, signature, digest));
    }

    /// @dev A well-formed ordinary signature prefix, validUntil || CurveOpening || CurveSig || CurveSig (spec
    /// §5.6, line 1143), followed by `tailLen` random bytes. The prefix grammar is the one of the existing parsers,
    /// unchanged in r2.8 (§5.6, lines 1113-1116); mode 0 never parses the tail.
    function _splitInput(bytes32 seed, uint256 tailLen)
        private
        pure
        returns (bytes memory sig, uint256 prefixLen, uint256 tail)
    {
        Rng memory r = Rng(seed);
        EOpening memory o = GlauxGen.randomOpening(r);
        ESig memory s0 = GlauxGen.sig(r, o.kind0);
        ESig memory s1 = GlauxGen.sig(r, o.kind1);
        uint40 vu = uint40(1 + GlauxGen.next(r) % type(uint40).max);
        bytes memory head = GlauxEncoder.sigBody(vu, o, s0, s1);
        sig = abi.encodePacked(head, GlauxGen.randBytes(r, tailLen));
        prefixLen = head.length;
        tail = tailLen;
    }

    function _randBytes(uint256 len) private returns (bytes memory out) {
        Rng memory r = rng;
        out = GlauxGen.randBytes(r, len);
        rng = r;
    }

    /// @dev A new generator state for the encoder's pure generators, drawn from the shared one.
    function _rngCopy() private returns (Rng memory) {
        return Rng(nextWord());
    }

    /// @dev decodeValidation rejects `data` with exactly `err`: the same bytes by STATICCALL and by CALL with value 0,
    /// balances, slots and logs unchanged, and no write attempted (spec §5.10, lines 1390-1391; §7.3, line 1882).
    function _assertDecoderRejects(address acct, bytes memory data, bytes memory err) private {
        (bool okStatic, bytes memory retStatic) = staticRaw(acct, data);
        assertFalse(okStatic, "decoder: STATICCALL succeeded");
        assertEq(retStatic, err, "decoder: STATICCALL error");
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        expectRevertExactKeepsBalances(acct, 0, data, err);
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "decoder: write attempted");
        assertSlotsUnchanged(acct, before);
    }

    /// @dev Malformed ABI calldata fails by STATICCALL and by CALL with value 0, with no write and balances kept.
    function _assertMalformedAbiFails(address acct, bytes memory data, uint256 i) private {
        (bool okStatic,) = staticRaw(acct, data);
        assertFalse(okStatic, string.concat("STATICCALL succeeded, input ", vm.toString(i)));
        uint256[4] memory before = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 selfBefore = address(this).balance;
        startDiff();
        (bool ok,) = callRaw(acct, 0, data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertFalse(ok, string.concat("CALL succeeded, input ", vm.toString(i)));
        assertEq(countWrites(a, acct, true), 0, "write on malformed ABI calldata");
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, acctBefore, "account balance changed");
        assertEq(address(this).balance, selfBefore, "caller balance changed");
    }

    /// @dev tokensReceived by STATICCALL and by CALL with value 0: empty success, no log, no write, balance kept.
    function _assertTokensReceivedEmpty(address acct) private {
        bytes memory data = _tokensReceivedData();
        uint256[4] memory before = snapshotSlots(acct);
        uint256 balanceBefore = acct.balance;
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = staticRaw(acct, data);
        bytes memory ret0 = callOkValue(acct, 0, data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "STATICCALL failed");
        assertEq(ret.length, 0, "STATICCALL returndata not empty");
        assertEq(ret0.length, 0, "value 0 returndata not empty");
        assertNoLogs(vm.getRecordedLogs());
        assertNoWrites(a, acct);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, balanceBefore, "balance changed");
    }

    /// @dev The negative of R5 on an uninitialized clone and on a forged anchor, with 1 wei and 1 ether.
    function _valueRevertOnTwoStates(bytes memory data) private {
        address fresh = _account(K_ZERO);
        address anchored = _account(K_ANCHORED);
        _assertValueReverts(fresh, 1, data);
        _assertValueReverts(fresh, 1 ether, data);
        _assertValueReverts(anchored, 1, data);
        _assertValueReverts(anchored, 1 ether, data);
    }

    /// @dev CALL with `value` > 0 must revert with empty data: both balances, the four slots and the logs unchanged,
    /// no write attempted, and no call issued by the account besides its DELEGATECALL to the implementation.
    /// The control STATICCALL first shows the entry exists and answers, so the revert can only come from the value.
    function _assertValueReverts(address acct, uint256 value, bytes memory data) private {
        (bool controlOk,) = staticRaw(acct, data);
        assertTrue(controlOk, "control: STATICCALL of the entry failed");
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        expectRevertExactKeepsBalances(acct, value, data, "");
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "write attempted on the account");
        assertSlotsUnchanged(acct, before);
        assertEq(countCalls(a, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall), 1, "no DELEGATECALL to impl");
        assertEq(_callsFrom(a, acct) + _callsFrom(a, IMPL_ADDR), 0, "call issued by the account");
    }

    /// @dev UNKNOWN with value > 0 outside active PQ mode: exactly NoModule(), both balances unchanged (no credit),
    /// no write attempted, no log, slots unchanged, and no forwarding beyond the clone's DELEGATECALL.
    function _assertUnknownNoModuleWithValue(address acct, uint256 value, bytes memory data) private {
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        expectRevertExactKeepsBalances(acct, value, data, errNoModule());
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "UNKNOWN with value: write attempted on the account");
        assertSlotsUnchanged(acct, before);
        assertEq(countCalls(a, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall), 1, "no DELEGATECALL to impl");
        assertEq(_callsFrom(a, acct) + _callsFrom(a, IMPL_ADDR), 0, "UNKNOWN with value forwarded a call");
    }

    /// @dev Empty calldata with value: the clone runtime accepts it without a DELEGATECALL; the value is credited.
    function _assertPlainTransferCredited(address acct, uint256 value) private {
        uint256 acctBefore = acct.balance;
        uint256 selfBefore = address(this).balance;
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(acct, value, "");
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(ret.length, 0, "plain transfer: returndata not empty");
        assertEq(acct.balance, acctBefore + value, "plain transfer: value not credited");
        assertEq(address(this).balance, selfBefore - value, "plain transfer: caller not debited");
        assertNoLogs(vm.getRecordedLogs());
        assertNoWrites(a, acct);
        assertSlotsUnchanged(acct, before);
        assertEq(countCalls(a, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall), 0, "delegated on transfer");
    }

    /// @dev UNKNOWN step 3: exactly NoModule(), balances, slots and logs unchanged.
    function _assertUnknownNoModule(address acct, bytes memory data) private {
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        expectRevertExactKeepsBalances(acct, 0, data, errNoModule());
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
    }

    /// @dev The three hooks with random well-formed arguments, and their magics (spec §5.9, lines 1378-1379).
    function _hookCalls() private returns (bytes[] memory d, bytes4[] memory magic) {
        d = new bytes[](3);
        magic = new bytes4[](3);
        d[0] = abi.encodeCall(
            IGlauxAccount.onERC721Received,
            (_randAddr(), _randAddr(), uint256(nextWord()), abi.encodePacked(nextWord(), bytes3(0xabcdef)))
        );
        magic[0] = ERC721_MAGIC;
        d[1] = abi.encodeCall(
            IGlauxAccount.onERC1155Received,
            (_randAddr(), _randAddr(), uint256(nextWord()), uint256(nextWord()), bytes(""))
        );
        magic[1] = ERC1155_MAGIC;
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amounts = new uint256[](2);
        ids[0] = uint256(nextWord());
        ids[1] = uint256(nextWord());
        amounts[0] = uint256(nextWord());
        amounts[1] = 1;
        d[2] = abi.encodeCall(
            IGlauxAccount.onERC1155BatchReceived, (_randAddr(), _randAddr(), ids, amounts, bytes(hex"01"))
        );
        magic[2] = ERC1155_BATCH_MAGIC;
        require(bytes4(d[0]) == SEL_ON_ERC721_RECEIVED, "selector mismatch");
        require(bytes4(d[1]) == SEL_ON_ERC1155_RECEIVED, "selector mismatch");
        require(bytes4(d[2]) == SEL_ON_ERC1155_BATCH_RECEIVED, "selector mismatch");
    }

    /// @dev Hook `which` with values 0, 1 wei and 1 ether, on an uninitialized clone, a forged anchor and LOCK on.
    function _hookAllValues(uint256 which) private {
        uint256[3] memory values = [uint256(0), 1, 1 ether];
        uint256[4] memory kinds = [K_ZERO, K_ANCHORED, K_LOCK, K_BORN];
        for (uint256 k = 0; k < 4; k++) {
            address acct = _account(kinds[k]);
            for (uint256 v = 0; v < 3; v++) {
                (bytes[] memory d, bytes4[] memory magic) = _hookCalls();
                _assertHookCredited(acct, values[v], d[which], magic[which]);
            }
        }
    }

    /// @dev The hook returns exactly abi.encode(magic) (32 bytes), credits `value`, writes nothing, logs nothing.
    function _assertHookCredited(address acct, uint256 value, bytes memory data, bytes4 magic) private {
        uint256 acctBefore = acct.balance;
        uint256 selfBefore = address(this).balance;
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(acct, value, data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(ret.length, 32, "hook returndata is not 32 bytes");
        assertEq(ret, abi.encode(magic), "hook magic");
        assertEq(acct.balance, acctBefore + value, "value not credited");
        assertEq(address(this).balance, selfBefore - value, "caller not debited");
        assertNoLogs(vm.getRecordedLogs());
        assertNoWrites(a, acct);
        assertSlotsUnchanged(acct, before);
    }

    /// @dev 1-3 byte calldata: fixed bytes and the 1-3 byte prefixes of a few known selectors.
    function _shortCalldata() private pure returns (bytes[] memory s) {
        s = new bytes[](9);
        s[0] = hex"00";
        s[1] = hex"ff";
        s[2] = hex"0000";
        s[3] = hex"ffffff";
        s[4] = abi.encodePacked(bytes1(SEL_STATE));
        s[5] = abi.encodePacked(bytes2(SEL_MODULE));
        s[6] = abi.encodePacked(bytes3(SEL_PQ_ROOT));
        s[7] = abi.encodePacked(bytes3(SEL_ON_ERC721_RECEIVED));
        s[8] = abi.encodePacked(bytes3(SEL_PUBLISH));
    }

    /// @dev Calls, creations and selfdestructs issued by `from` (balance and code reads are not counted).
    function _callsFrom(Vm.AccountAccess[] memory a, address from) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            VmSafe.AccountAccessKind k = a[i].kind;
            if (k == VmSafe.AccountAccessKind.DelegateCall || k == VmSafe.AccountAccessKind.CallCode) {
                if (k == VmSafe.AccountAccessKind.CallCode || a[i].account != IMPL_ADDR) n++;
                continue;
            }
            if (a[i].accessor != from) continue;
            if (
                k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall
                    || k == VmSafe.AccountAccessKind.Create || k == VmSafe.AccountAccessKind.SelfDestruct
            ) n++;
        }
    }

    /// @notice Spec 5.9, line 1382: the no-forwarding observer sees a nested DELEGATECALL.
    function test_DELEGATE_ACCESSOR1_nestedDelegatecall_isObserved() public {
        (address acct,) = freshClone();
        vm.etch(RECIPIENT, hex"00");
        vm.etch(IMPL_ADDR, abi.encodePacked(hex"5f5f5f5f73", RECIPIENT, hex"5af45000"));
        startDiff();
        callOkValue(acct, 0, hex"01");
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(countCalls(a, acct, RECIPIENT, VmSafe.AccountAccessKind.DelegateCall), 1, "nested delegate");
        assertEq(_callsFrom(a, acct), 1, "observer missed the nested delegate");
    }

    /// @dev Storage accesses, reads and writes, reverted or not, on `acct`'s storage.
    function _storageAccessesOf(Vm.AccountAccess[] memory a, address acct) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == acct) n++;
            }
        }
    }
}
