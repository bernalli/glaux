// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {Expect} from "../lib/Expect.sol";
import {GlauxGen, Rng} from "../lib/GlauxEncoder.sol";
import {Erc20Fixture} from "../base/fixtures/Erc20Fixture.sol";
import {Erc721Fixture} from "../base/fixtures/Erc721Fixture.sol";
import {Erc1155Fixture} from "../base/fixtures/Erc1155Fixture.sol";
import {Erc777Fixture} from "../base/fixtures/Erc777Fixture.sol";
// Imported so that its artifact is always compiled: setUp deploys it by name.
import {ReverterFixture} from "../base/fixtures/ReverterFixture.sol";

/// @notice Reception (spec §5.9, lines 1373-1384): plain value transfers at the 2,300 stipend, ERC-20, ERC-721,
/// ERC-1155 (single and batch) and ERC-777 transfers, the three receiver hooks, tokensReceived, supportsInterface and
/// the absence of any ERC-1820 access.
/// @dev Every property runs on an uninitialized clone (state 0) and on forged anchored clones with every subset of
/// LOCK, MODE_PQ and UPGRADED: reception must not depend on the state (spec §5.9, line 1380). Reception through
/// the entry contract and during birth is not covered here: those paths belong to the entry and birth tests.
contract GlauxReceiveTest is GlauxTestBase {
    /// @dev State kind 0 is the uninitialized clone; kinds 1-8 are anchored clones with a subset of the three flags.
    uint8 private constant STATE_KINDS = 9;
    uint256 private constant MAX_VALUE = 100 ether;
    uint256 private constant MAX_DATA = 300;
    uint256 private constant MAX_BATCH = 8;
    bytes4 private constant PQ_DISCOVERY_ID = 0xc73bddda;

    /// @dev An address that never holds code: the implementation of a clone that must never enter it.
    address private constant IMPL_WITHOUT_CODE =
        address(uint160(uint256(keccak256("glaux.test.receive.implWithoutCode"))));

    function setUp() public override {
        super.setUp();
        deployCodeTo("Erc20Fixture.sol:Erc20Fixture", TOKEN);
        deployCodeTo("Erc721Fixture.sol:Erc721Fixture", NFT);
        deployCodeTo("Erc1155Fixture.sol:Erc1155Fixture", MULTI);
        deployCodeTo("Erc777Fixture.sol:Erc777Fixture", FUNGIBLE);
        // Used as the implementation of a clone: it reverts on every call, so a clone over it can receive only if
        // the implementation is never entered.
        deployCodeTo("ReverterFixture.sol:ReverterFixture", abi.encode(bytes(hex"deadbeef")), REVERTER);
        // The registry has code on every chain; give it code here too, so that an implementation that checks for
        // code before calling it would still reach it and be seen.
        vm.etch(ERC1820_REGISTRY, hex"00");
        vm.label(TOKEN, "Erc20Fixture");
        vm.label(NFT, "Erc721Fixture");
        vm.label(MULTI, "Erc1155Fixture");
        vm.label(FUNGIBLE, "Erc777Fixture");
        vm.label(REVERTER, "ReverterFixture");
        vm.label(ERC1820_REGISTRY, "ERC1820Registry");
    }

    // =========================================================================================================
    // Plain value: empty calldata returns at once, without DELEGATECALL (spec §5.9, line 1377; P-09, §3, line 475)
    // =========================================================================================================

    /// Spec §5.9, line 1377: transfer() and send() at 2,300 gas succeed on an uninitialized clone.
    function test_P09_transferAndSend2300_uninitializedClone_succeed() public {
        address acct = _account(0);
        _transferCredited(acct, 1 ether);
        _sendCredited(acct, 1);
        _stipendOnlyReturnsEmpty(acct, 0);
        _stipendOnlyReturnsEmpty(acct, 3);
    }

    /// Spec §5.9, lines 1377 and 1380: the same on anchored clones, whatever LOCK, MODE_PQ and UPGRADED are.
    function test_P09_transferAndSend2300_anchoredClone_succeed() public {
        for (uint8 k = 1; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _transferCredited(acct, 1 ether);
            _sendCredited(acct, 1);
            _stipendOnlyReturnsEmpty(acct, 0);
            _stipendOnlyReturnsEmpty(acct, 3);
        }
    }

    /// Spec §5.9, line 1377: the clone runtime alone receives; an implementation without code changes nothing.
    function test_P09_emptyCalldata_implWithoutCode_succeeds() public {
        assertEq(IMPL_WITHOUT_CODE.code.length, 0, "precondition: the implementation address has code");
        address acct = createCloneOf(IMPL_WITHOUT_CODE, nextWord());
        _transferCredited(acct, 1 ether);
        _sendCredited(acct, 1);
        _stipendOnlyReturnsEmpty(acct, 0);
        _stipendOnlyReturnsEmpty(acct, 3);
    }

    /// Spec §5.9, line 1377: no DELEGATECALL on empty calldata. The implementation reverts on every call, with or
    /// without value, so any entry into it would make the transfer fail.
    function test_P09_emptyCalldata_revertingImpl_succeeds() public {
        address acct = createCloneOf(REVERTER, nextWord());
        // Control: one byte of calldata enters the implementation, which reverts. Under DELEGATECALL it reads its
        // revert data from the clone's empty storage, so the data is empty.
        Expect.expectRevertExact(acct, 0, hex"00", "");
        _transferCredited(acct, 1 ether);
        _sendCredited(acct, 1);
        _stipendOnlyReturnsEmpty(acct, 0);
        _stipendOnlyReturnsEmpty(acct, 3);
    }

    /// Spec §5.9, line 1377 and §5.5, line 1073: on empty calldata the clone issues no DELEGATECALL, never touches
    /// the implementation and writes nothing, in every state.
    function test_P09_emptyCalldata_noDelegatecall() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            Vm.AccountAccess[] memory a = _receiveEth(acct, 1 ether);
            assertNoDelegateCallFrom(a, acct);
            assertNoAccess(a, IMPL_ADDR);
            assertNoWrites(a, acct);
            a = _recordCall(acct, 2 ether, "");
            assertNoDelegateCallFrom(a, acct);
            assertNoAccess(a, IMPL_ADDR);
            assertNoWrites(a, acct);
        }
    }

    /// Spec §5.9, line 1377: any value is accepted and credited exactly, by transfer(), send() or a full-gas CALL.
    function testFuzz_P09_emptyCalldata_valueCredited(bytes32 seed, uint8 kind, uint8 how, uint256 value) public {
        reseed(seed);
        value = bound(value, 0, MAX_VALUE);
        address acct = _account(kind);
        uint256 selfBefore = address(this).balance;
        how = how % 3;
        if (how == 0) {
            _transferCredited(acct, value);
        } else if (how == 1) {
            _sendCredited(acct, value);
        } else {
            uint256 before = acct.balance;
            uint256[4] memory slots = snapshotSlots(acct);
            bytes memory ret = callOkValue(acct, value, "");
            assertEq(ret.length, 0, "empty calldata: returndata is not empty");
            assertEq(acct.balance, before + value, "empty calldata: value not credited");
            assertSlotsUnchanged(acct, slots);
        }
        assertEq(address(this).balance, selfBefore - value, "sender balance");
    }

    // =========================================================================================================
    // Tokens: every transfer arrives (spec §5.9, lines 1377-1381; DS-09, §0, line 281)
    // =========================================================================================================

    /// An ERC-20 transfer to the account is credited; the account is not involved and keeps its slots.
    function test_DS09_erc20Transfer_credited() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive20(acct, 1_000 + uint256(k));
        }
    }

    /// Spec §5.9, line 1378: ERC-721 safeTransferFrom without data reaches the account, whose hook accepts it.
    function test_DS09_erc721SafeTransfer_noData_accepted() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive721(acct, 100 + uint256(k), false, "");
        }
    }

    /// Spec §5.9, line 1378: the same with data, of several lengths.
    function test_DS09_erc721SafeTransfer_withData_accepted() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive721(acct, 200 + uint256(k), true, "");
            _receive721(acct, 300 + uint256(k), true, hex"c0ffee");
            _receive721(acct, 400 + uint256(k), true, _randBytes(MAX_DATA));
        }
    }

    /// Spec §5.9, lines 1378-1379: ERC-1155 safeTransferFrom (single) is accepted.
    function test_DS09_erc1155Single_accepted() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive1155(acct, 500 + uint256(k), 7, "");
            _receive1155(acct, 600 + uint256(k), 1, _randBytes(MAX_DATA));
        }
    }

    /// Spec §5.9, line 1379: ERC-1155 safeBatchTransferFrom is accepted, including an empty batch.
    function test_DS09_erc1155Batch_accepted() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive1155Batch(acct, 1_000 + 16 * uint256(k), 3, hex"01");
            _receive1155Batch(acct, 2_000 + 16 * uint256(k), 0, "");
            _receive1155Batch(acct, 3_000 + 16 * uint256(k), MAX_BATCH, _randBytes(MAX_DATA));
        }
    }

    /// Spec §5.9, line 1379: an ERC-777 send whose recipient's implementer is the account itself succeeds, because
    /// tokensReceived is an empty function that accepts.
    function test_DS09_erc777Send_tokensReceivedSucceeds() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _receive777(acct, 50 + uint256(k), "");
            _receive777(acct, 1, _randBytes(MAX_DATA));
        }
    }

    // =========================================================================================================
    // Receiver hooks: constant returns, exactly one 32-byte word (spec §5.9, lines 1378-1381)
    // =========================================================================================================

    /// Spec §5.9, line 1378: onERC721Received returns exactly abi.encode(0x150b7a02), in every state.
    function test_HOOKS_onERC721Received_exact32ByteMagic() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _hookOk(acct, 0, _hook721(address(this), RECIPIENT, 1, ""), ERC721_MAGIC);
            _hookOk(acct, 0, _hook721(address(0), address(0), type(uint256).max, _randBytes(MAX_DATA)), ERC721_MAGIC);
        }
    }

    /// Spec §5.9, lines 1378-1379: onERC1155Received returns exactly abi.encode(0xf23a6e61), in every state.
    function test_HOOKS_onERC1155Received_exact32ByteMagic() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _hookOk(acct, 0, _hook1155(address(this), RECIPIENT, 1, 1, ""), ERC1155_MAGIC);
            _hookOk(
                acct, 0, _hook1155(address(0), address(0), 0, type(uint256).max, _randBytes(MAX_DATA)), ERC1155_MAGIC
            );
        }
    }

    /// Spec §5.9, line 1379: onERC1155BatchReceived returns exactly abi.encode(0xbc197c81), in every state, also
    /// for empty arrays and arrays of different lengths (the hook does not inspect its arguments).
    function test_HOOKS_onERC1155BatchReceived_exact32ByteMagic() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _hookOk(
                acct,
                0,
                _hook1155Batch(address(this), RECIPIENT, new uint256[](0), new uint256[](0), ""),
                ERC1155_BATCH_MAGIC
            );
            _hookOk(
                acct,
                0,
                _hook1155Batch(address(this), RECIPIENT, _randWords(MAX_BATCH), _randWords(MAX_BATCH), hex"01"),
                ERC1155_BATCH_MAGIC
            );
        }
    }

    /// Spec §5.9, lines 1378-1381: for any well-formed arguments, any value and any state, each hook returns
    /// exactly its 32-byte magic word, credits the value and leaves the slots unchanged. The hooks do not read LOCK
    /// (line 1380): the state kinds include it.
    function testFuzz_HOOKS_hooks_anyArgsAnyStateAnyValue_magic(bytes32 seed, uint8 kind, uint8 which, uint256 value)
        public
    {
        reseed(seed);
        value = bound(value, 0, MAX_VALUE);
        address acct = _account(kind);
        (bytes memory data, bytes4 magic) = _randomHookCall(which % 3);
        _hookOk(acct, value, data, magic);
    }

    /// call value (spec §11.1, lines 2831-2839) and §5.10, line 1407: the three hooks accept value; it is credited and
    /// the return is unchanged.
    function test_F21_HOOKS_valuePositive_credited() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _hookOk(acct, 1, _hook721(address(this), RECIPIENT, 9, hex"aa"), ERC721_MAGIC);
            _hookOk(acct, 1 ether, _hook1155(address(this), RECIPIENT, 9, 2, hex"bb"), ERC1155_MAGIC);
            _hookOk(
                acct,
                7 ether,
                _hook1155Batch(address(this), RECIPIENT, _randWords(MAX_BATCH), _randWords(MAX_BATCH), hex"cc"),
                ERC1155_BATCH_MAGIC
            );
        }
    }

    // =========================================================================================================
    // tokensReceived: empty and pure (spec §5.9, line 1379; §5.10, lines 1404-1407)
    // =========================================================================================================

    /// Spec §5.9, line 1379: tokensReceived with the arguments an ERC-777 token sends succeeds with empty
    /// returndata, by STATICCALL and by CALL with value 0, in every state.
    function test_HOOKS_tokensReceived_staticcallAndCallValueZero_emptyReturn() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _tokensReceivedOk(
                acct,
                abi.encodeWithSelector(
                    SEL_TOKENS_RECEIVED, address(this), address(this), acct, uint256(5), hex"01", bytes("")
                )
            );
        }
    }

    /// Spec §5.9, line 1379: the same for any well-formed arguments.
    function testFuzz_HOOKS_tokensReceived_anyArgsAnyState_emptyReturn(bytes32 seed, uint8 kind) public {
        reseed(seed);
        address acct = _account(kind);
        _tokensReceivedOk(acct, _tokensReceivedData(_randAddress()));
        _tokensReceivedOk(acct, _tokensReceivedData(acct));
    }

    /// Spec §5.10, lines 1404-1407 (closed list: tokensReceived is pure): a CALL with value > 0 reverts with empty
    /// data and the value stays with the sender. The same calldata succeeds without value, so value is the cause.
    function test_HOOKS_R5_tokensReceived_valuePositive_revertsEmpty() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            bytes memory data = abi.encodeWithSelector(
                SEL_TOKENS_RECEIVED, address(this), address(this), acct, uint256(5), hex"01", bytes("")
            );
            _valueRevertsEmpty(acct, data, 1);
            _valueRevertsEmpty(acct, data, 1 ether);
        }
    }

    /// Spec §5.10, lines 1404-1407: the same for any well-formed arguments, any state and any positive value.
    function testFuzz_HOOKS_R5_tokensReceived_valuePositive_revertsEmpty(bytes32 seed, uint8 kind, uint256 value)
        public
    {
        reseed(seed);
        value = bound(value, 1, MAX_VALUE);
        address acct = _account(kind);
        _valueRevertsEmpty(acct, _tokensReceivedData(acct), value);
    }

    // =========================================================================================================
    // ERC-165 (spec §5.9, lines 1379-1380; §5.10, lines 1404-1407)
    // =========================================================================================================

    /// The ERC-165, ERC-721 receiver, ERC-1155 receiver and PQ discovery IDs are supported in every state.
    function test_ERC165_supportsInterface_trueForFour() public {
        bytes4[4] memory ids = [IID_ERC165, IID_ERC721_RECEIVER, IID_ERC1155_RECEIVER, PQ_DISCOVERY_ID];
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < ids.length; i++) {
                assertTrue(_supports(acct, ids[i], true), _idMessage("STATICCALL: expected true for ", ids[i]));
                assertTrue(_supports(acct, ids[i], false), _idMessage("CALL: expected true for ", ids[i]));
            }
        }
    }

    /// Spec §5.9, lines 1379-1380: false for every other id. The list covers tokensReceived (present but not
    /// announced) and the ERC-777 recipient hash, 0xffffffff (which ERC-165 requires to be false), the token
    /// interfaces, near misses of supported ids and every selector the account knows.
    function test_ERC165_supportsInterface_falseForErc777AndOthers() public {
        bytes4[] memory known = knownSelectors();
        bytes4[] memory extra = _falseIds();
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < known.length; i++) {
                _assertSupports(acct, known[i]);
            }
            for (uint256 i = 0; i < extra.length; i++) {
                assertFalse(_isTrueId(extra[i]), "test list: a true id among the false ones");
                _assertSupports(acct, extra[i]);
            }
        }
    }

    /// ERC-165 returns false for every id outside the four supported ids, in any state.
    function testFuzz_ERC165_supportsInterface_falseOutsideSupportedIds(bytes32 seed, uint8 kind, bytes4 id) public {
        vm.assume(!_isTrueId(id));
        reseed(seed);
        address acct = _account(kind);
        assertFalse(_supports(acct, id, true), _idMessage("STATICCALL: expected false for ", id));
        assertFalse(_supports(acct, id, false), _idMessage("CALL: expected false for ", id));
    }

    /// Spec §5.10, lines 1404-1407 (closed list: supportsInterface is a view): a CALL with value > 0 reverts with
    /// empty data and the value stays with the sender, for a true and a false id. The same calldata succeeds by
    /// STATICCALL, so value is the cause.
    function test_HOOKS_R5_supportsInterface_valuePositive_revertsEmpty() public {
        bytes4[4] memory ids = [IID_ERC165, IID_ERC721_RECEIVER, IID_ERC1155_RECEIVER, SEL_TOKENS_RECEIVED];
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            for (uint256 i = 0; i < ids.length; i++) {
                _valueRevertsEmpty(acct, abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, ids[i]), 1);
            }
        }
    }

    /// Spec §5.10, lines 1404-1407: the same for any id, any state and any positive value.
    function testFuzz_HOOKS_R5_supportsInterface_valuePositive_revertsEmpty(
        bytes32 seed,
        uint8 kind,
        bytes4 id,
        uint256 value
    ) public {
        reseed(seed);
        value = bound(value, 1, MAX_VALUE);
        address acct = _account(kind);
        _valueRevertsEmpty(acct, abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, id), value);
    }

    // =========================================================================================================
    // No ERC-1820 (spec §5.9, line 1384)
    // =========================================================================================================

    /// Spec §5.9, line 1384: creating a clone through Nick touches no registry; the accessed accounts are only
    /// Nick, the new clone and this contract.
    function test_DS09_noErc1820Access_cloneCreation() public {
        bytes32 c = nextWord();
        address expected = cloneAddress(c);
        startDiff();
        address acct = createClone(c);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(acct, expected, "clone address");
        assertNoAccess(a, ERC1820_REGISTRY);
        address[] memory allowed = new address[](4);
        allowed[0] = NICK;
        allowed[1] = acct;
        allowed[2] = address(this);
        allowed[3] = address(vm);
        assertAccessedSubset(a, allowed);
    }

    /// Spec §5.9, line 1384 and §5.5, line 1073: no reception path touches the ERC-1820 registry or any account
    /// outside {the account, the implementation, the token, this contract}, and none writes the account's storage.
    /// Every path runs in every state.
    function test_DS09_noErc1820Access_reception() public {
        for (uint8 k = 0; k < STATE_KINDS; k++) {
            address acct = _account(k);
            _assertReceptionAccesses(_receiveEth(acct, 1 ether), acct, acct);
            _assertReceptionAccesses(_recordCall(acct, 1, ""), acct, acct);
            _assertReceptionAccesses(_receive20(acct, 10), acct, TOKEN);
            _assertReceptionAccesses(_receive721(acct, 700 + uint256(k), false, ""), acct, NFT);
            _assertReceptionAccesses(_receive721(acct, 800 + uint256(k), true, hex"0102"), acct, NFT);
            _assertReceptionAccesses(_receive1155(acct, 900 + uint256(k), 4, hex"03"), acct, MULTI);
            _assertReceptionAccesses(_receive1155Batch(acct, 4_000 + 16 * uint256(k), 2, hex"04"), acct, MULTI);
            _assertReceptionAccesses(_receive777(acct, 6, hex"05"), acct, FUNGIBLE);
            _assertReceptionAccesses(_recordCall(acct, 1, _hook721(address(this), RECIPIENT, 1, "")), acct, acct);
            _assertReceptionAccesses(_recordCall(acct, 0, _hook1155(address(this), RECIPIENT, 1, 1, "")), acct, acct);
            _assertReceptionAccesses(
                _recordCall(acct, 1, _hook1155Batch(address(this), RECIPIENT, new uint256[](1), new uint256[](1), "")),
                acct,
                acct
            );
            _assertReceptionAccesses(_recordCall(acct, 0, _tokensReceivedData(acct)), acct, acct);
            _assertReceptionAccesses(
                _recordCall(acct, 0, abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, IID_ERC165)), acct, acct
            );
        }
    }

    // =========================================================================================================
    // Private helpers
    // =========================================================================================================

    /// @dev Kind 0 (mod 9): an uninitialized clone, state 0. Kinds 1-8: a reachable forged anchored clone
    /// (reachableAnchoredClone: just born, updateNonce 0, or after curve changes; n 3 or 4, m 0 to 4) with the subset
    /// (kind - 1) of {LOCK, MODE_PQ, UPGRADED} ORed in (spec §5.4, line 1047).
    function _account(uint8 kind) private returns (address acct) {
        kind = kind % STATE_KINDS;
        if (kind == 0) {
            (acct,) = freshClone();
            assertEq(stateOf(acct), 0, "uninitialized clone: state is not 0");
            return acct;
        }
        (acct,) = reachableAnchoredClone();
        uint8 m = kind - 1;
        uint256 bits;
        if ((m & 1) != 0) bits |= LOCK;
        if ((m & 2) != 0) bits |= MODE_PQ;
        if ((m & 4) != 0) bits |= UPGRADED;
        if (bits != 0) orState(acct, bits);
    }

    function _randAddress() private returns (address) {
        return address(uint160(uint256(nextWord())));
    }

    function _randBytes(uint256 maxLen) private returns (bytes memory out) {
        Rng memory r = rng;
        uint256 len = GlauxGen.next(r) % (maxLen + 1);
        out = GlauxGen.randBytes(r, len);
        rng = r;
    }

    function _randWords(uint256 maxLen) private returns (uint256[] memory w) {
        uint256 len = uint256(nextWord()) % (maxLen + 1);
        w = new uint256[](len);
        for (uint256 i = 0; i < len; i++) {
            w[i] = uint256(nextWord());
        }
    }

    // ------------------------------------------------------------------------------------------- plain value

    function _transferCredited(address acct, uint256 value) private {
        uint256 before = acct.balance;
        uint256[4] memory slots = snapshotSlots(acct);
        payable(acct).transfer(value);
        assertEq(acct.balance, before + value, "transfer: value not credited");
        assertSlotsUnchanged(acct, slots);
    }

    function _sendCredited(address acct, uint256 value) private {
        uint256 before = acct.balance;
        uint256[4] memory slots = snapshotSlots(acct);
        bool sent = payable(acct).send(value);
        assertTrue(sent, "send: returned false");
        assertEq(acct.balance, before + value, "send: value not credited");
        assertSlotsUnchanged(acct, slots);
    }

    /// @dev Value 0 with a gas limit of exactly 2,300, or value > 0 with gas argument 0, which leaves the callee only
    /// the 2,300 stipend. Either way the call succeeds and returns no data.
    function _stipendOnlyReturnsEmpty(address acct, uint256 value) private {
        uint256 before = acct.balance;
        bool ok;
        bytes memory ret;
        if (value == 0) {
            (ok, ret) = acct.call{gas: 2300}("");
        } else {
            (ok, ret) = acct.call{value: value, gas: 0}("");
        }
        assertTrue(ok, "2,300 gas: empty calldata failed");
        assertEq(ret.length, 0, "2,300 gas: returndata is not empty");
        assertEq(acct.balance, before + value, "2,300 gas: value not credited");
    }

    // ---------------------------------------------------------------------------------------- recorded paths

    /// @dev One CALL from this contract under state-diff recording; it must succeed.
    function _recordCall(address target, uint256 value, bytes memory data)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        startDiff();
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        a = stopDiff();
        if (!ok) {
            assertEq(ret, bytes(""), "recorded call reverted");
            assertTrue(false, "recorded call reverted");
        }
    }

    function _receiveEth(address acct, uint256 value) private returns (Vm.AccountAccess[] memory a) {
        uint256 before = acct.balance;
        startDiff();
        payable(acct).transfer(value);
        a = stopDiff();
        assertEq(acct.balance, before + value, "transfer: value not credited");
    }

    function _receive20(address acct, uint256 amount) private returns (Vm.AccountAccess[] memory a) {
        Erc20Fixture token = Erc20Fixture(TOKEN);
        token.fixtureSetBalance(address(this), amount);
        uint256 before = token.balanceOf(acct);
        uint256[4] memory slots = snapshotSlots(acct);
        a = _recordCall(TOKEN, 0, abi.encodeWithSignature("transfer(address,uint256)", acct, amount));
        assertEq(token.balanceOf(acct), before + amount, "ERC-20: amount not credited");
        assertSlotsUnchanged(acct, slots);
    }

    function _receive721(address acct, uint256 id, bool withData, bytes memory data)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Erc721Fixture nft = Erc721Fixture(NFT);
        nft.fixtureSetOwner(id, address(this));
        uint256[4] memory slots = snapshotSlots(acct);
        bytes memory cd = withData
            ? abi.encodeWithSignature("safeTransferFrom(address,address,uint256,bytes)", address(this), acct, id, data)
            : abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", address(this), acct, id);
        a = _recordCall(NFT, 0, cd);
        assertEq(nft.ownerOf(id), acct, "ERC-721: token not received");
        // The fixture calls the hook only on an address with code: one call proves the account's hook accepted.
        assertEq(countCalls(a, NFT, acct, VmSafe.AccountAccessKind.Call), 1, "ERC-721: hook not called exactly once");
        assertSlotsUnchanged(acct, slots);
    }

    function _receive1155(address acct, uint256 id, uint256 amount, bytes memory data)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Erc1155Fixture multi = Erc1155Fixture(MULTI);
        multi.fixtureSetBalance(id, address(this), amount);
        uint256 before = multi.balanceOf(acct, id);
        uint256[4] memory slots = snapshotSlots(acct);
        a = _recordCall(
            MULTI,
            0,
            abi.encodeWithSignature(
                "safeTransferFrom(address,address,uint256,uint256,bytes)", address(this), acct, id, amount, data
            )
        );
        assertEq(multi.balanceOf(acct, id), before + amount, "ERC-1155: amount not credited");
        assertEq(countCalls(a, MULTI, acct, VmSafe.AccountAccessKind.Call), 1, "ERC-1155: hook not called exactly once");
        assertSlotsUnchanged(acct, slots);
    }

    function _receive1155Batch(address acct, uint256 firstId, uint256 n, bytes memory data)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Erc1155Fixture multi = Erc1155Fixture(MULTI);
        uint256[] memory ids = new uint256[](n);
        uint256[] memory amounts = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            ids[i] = firstId + i;
            amounts[i] = i + 1;
            multi.fixtureSetBalance(ids[i], address(this), amounts[i]);
        }
        uint256[4] memory slots = snapshotSlots(acct);
        a = _recordCall(
            MULTI,
            0,
            abi.encodeWithSignature(
                "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
                address(this),
                acct,
                ids,
                amounts,
                data
            )
        );
        for (uint256 i = 0; i < n; i++) {
            assertEq(multi.balanceOf(acct, ids[i]), amounts[i], "ERC-1155 batch: amount not credited");
        }
        assertEq(countCalls(a, MULTI, acct, VmSafe.AccountAccessKind.Call), 1, "ERC-1155 batch: hook not called once");
        assertSlotsUnchanged(acct, slots);
    }

    function _receive777(address acct, uint256 amount, bytes memory data)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Erc777Fixture fungible = Erc777Fixture(FUNGIBLE);
        fungible.fixtureSetBalance(address(this), amount);
        // The account registers nothing (spec §5.9, line 1384); the test world names the implementer directly.
        fungible.fixtureSetImplementer(acct, acct);
        uint256 before = fungible.fixtureBalanceOf(acct);
        uint256[4] memory slots = snapshotSlots(acct);
        a = _recordCall(FUNGIBLE, 0, abi.encodeWithSignature("send(address,uint256,bytes)", acct, amount, data));
        assertEq(fungible.fixtureBalanceOf(acct), before + amount, "ERC-777: amount not credited");
        assertEq(
            countCalls(a, FUNGIBLE, acct, VmSafe.AccountAccessKind.Call), 1, "ERC-777: tokensReceived not called once"
        );
        assertSlotsUnchanged(acct, slots);
    }

    /// @dev No access to the registry; every accessed account is the account, the implementation, `fixture`, this
    /// contract or the cheatcode address; no surviving write to the account's storage.
    function _assertReceptionAccesses(Vm.AccountAccess[] memory a, address acct, address fixture) private view {
        assertNoAccess(a, ERC1820_REGISTRY);
        address[] memory allowed = new address[](5);
        allowed[0] = acct;
        allowed[1] = IMPL_ADDR;
        allowed[2] = fixture;
        allowed[3] = address(this);
        allowed[4] = address(vm);
        assertAccessedSubset(a, allowed);
        assertNoWrites(a, acct);
    }

    // ------------------------------------------------------------------------------------------- hook calls

    function _hook721(address operator, address from, uint256 id, bytes memory data)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(SEL_ON_ERC721_RECEIVED, operator, from, id, data);
    }

    function _hook1155(address operator, address from, uint256 id, uint256 amount, bytes memory data)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(SEL_ON_ERC1155_RECEIVED, operator, from, id, amount, data);
    }

    function _hook1155Batch(
        address operator,
        address from,
        uint256[] memory ids,
        uint256[] memory amounts,
        bytes memory data
    ) private pure returns (bytes memory) {
        return abi.encodeWithSelector(SEL_ON_ERC1155_BATCH_RECEIVED, operator, from, ids, amounts, data);
    }

    /// @dev Random well-formed arguments for hook `which` (0: ERC-721, 1: ERC-1155, 2: ERC-1155 batch). The two batch
    /// arrays have independent lengths.
    function _randomHookCall(uint8 which) private returns (bytes memory data, bytes4 magic) {
        address operator = _randAddress();
        address from = _randAddress();
        bytes memory extra = _randBytes(MAX_DATA);
        if (which == 0) {
            return (_hook721(operator, from, uint256(nextWord()), extra), ERC721_MAGIC);
        }
        if (which == 1) {
            return (_hook1155(operator, from, uint256(nextWord()), uint256(nextWord()), extra), ERC1155_MAGIC);
        }
        return
            (_hook1155Batch(operator, from, _randWords(MAX_BATCH), _randWords(MAX_BATCH), extra), ERC1155_BATCH_MAGIC);
    }

    /// @dev The hook succeeds and returns exactly one word: the magic in the first 4 bytes and zero padding, the ABI
    /// encoding of bytes4 that a standard token decodes (a decoder rejects dirty padding). The value is credited and
    /// the account's slots are unchanged (spec §5.9, line 1380).
    function _hookOk(address acct, uint256 value, bytes memory data, bytes4 magic) private {
        uint256 before = acct.balance;
        uint256 selfBefore = address(this).balance;
        uint256[4] memory slots = snapshotSlots(acct);
        bytes memory ret = callOkValue(acct, value, data);
        assertEq(ret.length, 32, "hook: returndata is not exactly 32 bytes");
        assertEq(ret, abi.encode(magic), "hook: returndata is not the magic word");
        assertEq(acct.balance, before + value, "hook: value not credited");
        assertEq(address(this).balance, selfBefore - value, "hook: sender balance");
        assertSlotsUnchanged(acct, slots);
    }

    // --------------------------------------------------------------------------------------- tokensReceived

    function _tokensReceivedData(address to) private returns (bytes memory) {
        return abi.encodeWithSelector(
            SEL_TOKENS_RECEIVED,
            _randAddress(),
            _randAddress(),
            to,
            uint256(nextWord()),
            _randBytes(MAX_DATA),
            _randBytes(MAX_DATA)
        );
    }

    function _tokensReceivedOk(address acct, bytes memory data) private {
        uint256 before = acct.balance;
        uint256[4] memory slots = snapshotSlots(acct);
        (bool ok, bytes memory ret) = staticRaw(acct, data);
        assertTrue(ok, "tokensReceived: STATICCALL reverted");
        assertEq(ret.length, 0, "tokensReceived: STATICCALL returned data");
        (ok, ret) = callRaw(acct, 0, data);
        assertTrue(ok, "tokensReceived: CALL with value 0 reverted");
        assertEq(ret.length, 0, "tokensReceived: CALL with value 0 returned data");
        assertEq(acct.balance, before, "tokensReceived: balance changed");
        assertSlotsUnchanged(acct, slots);
    }

    // ------------------------------------------------------------------------------------------- closed list

    /// @dev The call succeeds by STATICCALL (precondition: the calldata is valid), then a CALL with `value` reverts
    /// with empty data, both balances unchanged, slots unchanged (spec §5.10, lines 1404-1408).
    function _valueRevertsEmpty(address acct, bytes memory data, uint256 value) private {
        (bool ok,) = staticRaw(acct, data);
        assertTrue(ok, "precondition: the calldata fails even without value");
        uint256[4] memory slots = snapshotSlots(acct);
        expectRevertExactKeepsBalances(acct, value, data, "");
        assertSlotsUnchanged(acct, slots);
    }

    // ---------------------------------------------------------------------------------------------- ERC-165

    function _isTrueId(bytes4 id) private pure returns (bool) {
        return id == IID_ERC165 || id == IID_ERC721_RECEIVER || id == IID_ERC1155_RECEIVER || id == PQ_DISCOVERY_ID;
    }

    function _falseIds() private pure returns (bytes4[] memory s) {
        s = new bytes4[](11);
        s[0] = SEL_TOKENS_RECEIVED; // the ERC-777 hook exists but is not announced (spec §5.9, line 1379)
        s[1] = bytes4(keccak256("ERC777TokensRecipient"));
        s[2] = 0xffffffff; // ERC-165: must be false
        s[3] = 0x00000000;
        s[4] = 0x80ac58cd; // ERC-721 token
        s[5] = 0xd9b67a26; // ERC-1155 token
        s[6] = 0x01ffc9a6;
        s[7] = 0x150b7a03;
        s[8] = 0x4e2312e1;
        s[9] = 0x81ffc9a7;
        s[10] = 0xbc197c80;
    }

    /// @dev supportsInterface by STATICCALL or by CALL with value 0. The returndata must be one ABI bool word.
    function _supports(address acct, bytes4 id, bool viaStatic) private returns (bool) {
        bytes memory data = abi.encodeWithSelector(SEL_SUPPORTS_INTERFACE, id);
        bool ok;
        bytes memory ret;
        if (viaStatic) {
            (ok, ret) = staticRaw(acct, data);
        } else {
            (ok, ret) = callRaw(acct, 0, data);
        }
        assertTrue(ok, _idMessage("supportsInterface reverted for ", id));
        assertEq(ret.length, 32, _idMessage("supportsInterface: returndata is not 32 bytes for ", id));
        uint256 w = abi.decode(ret, (uint256));
        assertLe(w, 1, _idMessage("supportsInterface: not a boolean word for ", id));
        return w == 1;
    }

    function _assertSupports(address acct, bytes4 id) private {
        bool expected = _isTrueId(id);
        assertEq(_supports(acct, id, true), expected, _idMessage("STATICCALL: wrong answer for ", id));
        assertEq(_supports(acct, id, false), expected, _idMessage("CALL: wrong answer for ", id));
    }

    function _idMessage(string memory prefix, bytes4 id) private pure returns (string memory) {
        return string.concat(prefix, vm.toString(bytes32(id)));
    }
}
