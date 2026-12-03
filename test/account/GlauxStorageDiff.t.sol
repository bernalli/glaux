// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {GlauxEncoder, GlauxGen, EHashOpening, EOpening, ESig, Rng} from "../lib/GlauxEncoder.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {Erc20Fixture} from "../base/fixtures/Erc20Fixture.sol";
import {Erc721Fixture} from "../base/fixtures/Erc721Fixture.sol";
import {Erc1155Fixture} from "../base/fixtures/Erc1155Fixture.sol";
import {Erc777Fixture} from "../base/fixtures/Erc777Fixture.sol";

/// @notice Storage-diff and state-bit invariants of the paths that must write nothing: reception, the receiver
/// hooks, tokensReceived, supportsInterface, the four views, ERC-1271, the decoder view decodeValidation and an
/// unknown selector (spec §5.5, lines 1073-1074; §11.3, lines 3114-3120).
/// @dev These tests record with vm.startStateDiffRecording and never measure gas. A write counts when it was not
/// reverted; a write under DELEGATECALL is attributed to the storage owner, so the clone's slots are inspected by
/// the storage account of every access. Each path also checks its outcome, so that a path that never reached the
/// implementation cannot pass for one that wrote nothing.
contract GlauxStorageDiffTest is GlauxTestBase {
    uint256 private constant BIG = 1e40;
    uint256 private constant MAX_STEPS = 8;
    /// @dev Number of entry kinds drawn by the property tests (see _randomEntry).
    uint256 private constant ENTRY_KINDS = 15;
    /// @dev Entries exercised by _view include the four views, decodeValidation mode 0 and isValidSignature.
    uint256 private constant VIEW_KINDS = 6;

    function setUp() public override {
        super.setUp();
        deployCodeTo("Erc20Fixture.sol:Erc20Fixture", TOKEN);
        deployCodeTo("Erc721Fixture.sol:Erc721Fixture", NFT);
        deployCodeTo("Erc1155Fixture.sol:Erc1155Fixture", MULTI);
        deployCodeTo("Erc777Fixture.sol:Erc777Fixture", FUNGIBLE);
        Erc20Fixture(TOKEN).fixtureSetBalance(address(this), BIG);
        Erc777Fixture(FUNGIBLE).fixtureSetBalance(address(this), BIG);
        vm.label(TOKEN, "Erc20Fixture");
        vm.label(NFT, "Erc721Fixture");
        vm.label(MULTI, "Erc1155Fixture");
        vm.label(FUNGIBLE, "Erc777Fixture");
    }

    // ============================================================================================ I-07, per path

    /// @notice Empty calldata, by CALL with value 0 and > 0 and by transfer()/send() with the 2,300 stipend, writes
    /// no slot and emits nothing (spec §5.5, line 1073; §5.9, line 1377).
    function test_I07_emptyCalldata_writesNoSlotNoLog() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            _emptyCall(acct, 0);
            _emptyCall(acct, 1 ether);
            payable(acct).transfer(1);
            assertTrue(payable(acct).send(2), "send() to the clone failed");
            _closeDirect(acct, before);
        }
    }

    /// @notice Token reception through the fixtures (ERC-20 transfer, ERC-721 transferFrom and both safe variants,
    /// ERC-1155 single and batch, ERC-777 send with the account as its own implementer) writes no account slot and
    /// the account emits nothing (spec §5.5, line 1073; §5.9, lines 1377-1381).
    function test_I07_tokenReception_writesNoSlotNoAccountLog() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            _prepare(acct);
            bytes32 w = keccak256(abi.encode("reception", i));
            uint256[4] memory before = _open(acct);
            _erc20(acct, w);
            _erc721(acct, keccak256(abi.encode(w, 0)), 0);
            _erc721(acct, keccak256(abi.encode(w, 1)), 1);
            _erc721(acct, keccak256(abi.encode(w, 2)), 2);
            _erc1155Single(acct, keccak256(abi.encode(w, 3)));
            _erc1155Batch(acct, keccak256(abi.encode(w, 4)));
            _erc777(acct, keccak256(abi.encode(w, 5)));
            _closeVia(acct, before);
        }
    }

    /// @notice The three receiver hooks, called directly with value 0 and > 0, return their constant, write no slot
    /// and emit nothing (spec §5.5, line 1073; §5.9, lines 1378-1381; §5.10, line 1407).
    function test_I07_HOOKS_hooks_writeNoSlotNoLog() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 h = 0; h < 3; h++) {
                _hook(acct, h, 0, keccak256(abi.encode("hook", i, h)));
                _hook(acct, h, 1 + h, keccak256(abi.encode("hook value", i, h)));
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice tokensReceived by STATICCALL and by CALL with value 0 returns empty data, writes no slot and emits
    /// nothing (spec §5.5, line 1073; §5.9, line 1379).
    function test_I07_HOOKS_tokensReceived_writesNoSlotNoLog() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            _tokensReceived(acct, 0, keccak256(abi.encode("tr static", i)));
            _tokensReceived(acct, 1, keccak256(abi.encode("tr call", i)));
            _closeDirect(acct, before);
        }
    }

    /// @notice tokensReceived by CALL with value > 0 reverts with empty data and writes no slot (row HOOKS with
    /// R5; spec §5.10, lines 1404-1406).
    function test_I07_HOOKS_R5_tokensReceivedWithValue_revertsEmpty_writesNoSlot() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            _tokensReceived(acct, 2, keccak256(abi.encode("tr value", i)));
            _closeDirect(acct, before);
        }
    }

    /// @notice supportsInterface by STATICCALL and by CALL with value 0, for the three announced ids and for
    /// others, writes no slot and emits nothing (spec §5.5, line 1073; §5.9, lines 1379-1380).
    function test_I07_supportsInterface_writesNoSlotNoLog() public {
        bytes4[6] memory ids =
            [IID_ERC165, IID_ERC721_RECEIVER, IID_ERC1155_RECEIVER, SEL_TOKENS_RECEIVED, bytes4(0xffffffff), bytes4(0)];
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 k = 0; k < ids.length; k++) {
                _supportsInterface(acct, 0, ids[k]);
                _supportsInterface(acct, 1, ids[k]);
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice supportsInterface by CALL with value > 0 reverts with empty data and writes no slot (row HOOKS
    /// with R5; spec §5.10, lines 1404-1406).
    function test_I07_HOOKS_R5_supportsInterfaceWithValue_revertsEmpty_writesNoSlot() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            _supportsInterface(acct, 2, IID_ERC165);
            _supportsInterface(acct, 2, 0xffffffff);
            _closeDirect(acct, before);
        }
    }

    /// @notice state(), module(), initHash(), pqRoot(), decodeValidation mode 0 and isValidSignature by STATICCALL
    /// and by CALL with value 0 return their result, write no slot and emit nothing (spec §5.5, lines
    /// 1073-1074; §5.10, lines 1390-1391 and 1397-1398; I-07, §11.3, line 3118: decoder no write).
    function test_I07_views_writeNoSlotNoLog() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 v = 0; v < VIEW_KINDS; v++) {
                _view(acct, v, 0);
                _view(acct, v, 1);
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice The same six entries reject a CALL with value before any storage write (spec §5.10).
    function test_I07_R5_viewsWithValue_revertEmpty_writeNoSlot() public {
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 v = 0; v < VIEW_KINDS; v++) {
                _view(acct, v, 2);
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice An unknown selector or 1-3 bytes of calldata with value > 0 is accepted with empty returndata, writes
    /// no slot and emits nothing (row UNKNOWN step 1; spec §5.5, line 1073; §5.9, lines 1382-1383).
    function test_I07_UNKNOWN_1_valuePositive_writesNoSlotNoLog() public {
        bytes[] memory probes = _unknownProbes();
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 k = 0; k < probes.length; k++) {
                _unknown(acct, 1 + k, probes[k]);
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice An unknown selector or 1-3 bytes of calldata with value 0 reverts NoModule (no module exists before
    /// MIGRA), writes no slot and emits nothing (row UNKNOWN step 3; spec §5.9, lines 1382-1383).
    function test_I07_UNKNOWN_3_valueZero_NoModule_writesNoSlotNoLog() public {
        bytes[] memory probes = _unknownProbes();
        address[] memory subjects = _subjects();
        for (uint256 i = 0; i < subjects.length; i++) {
            address acct = subjects[i];
            uint256[4] memory before = _open(acct);
            for (uint256 k = 0; k < probes.length; k++) {
                _unknown(acct, 0, probes[k]);
            }
            _closeDirect(acct, before);
        }
    }

    /// @notice With LOCK, MODE_PQ or UPGRADED forced on an anchored state, reception, the hooks, tokensReceived,
    /// supportsInterface and the views still write no slot: hooks read no state and the rule has no state condition
    /// (spec §5.5, line 1073; §5.9, lines 1380-1381). An unknown selector is left out: under MODE_PQ it belongs
    /// to the module rules.
    function test_I07_forcedFlags_receptionHooksViews_writeNoSlot() public {
        uint256[3] memory flags = [LOCK, MODE_PQ, UPGRADED];
        for (uint256 f = 0; f < flags.length; f++) {
            (address acct,) = anchoredClone(reachableOpening(4, 3), 1);
            orState(acct, flags[f]);
            _prepare(acct);
            bytes32 w = keccak256(abi.encode("flags", f));
            uint256[4] memory before = _open(acct);
            _emptyCall(acct, 1);
            _erc20(acct, w);
            _erc721(acct, keccak256(abi.encode(w, 1)), 1);
            _erc721(acct, keccak256(abi.encode(w, 2)), 2);
            _erc1155Single(acct, keccak256(abi.encode(w, 3)));
            _erc1155Batch(acct, keccak256(abi.encode(w, 4)));
            _erc777(acct, keccak256(abi.encode(w, 5)));
            for (uint256 h = 0; h < 3; h++) {
                _hook(acct, h, h, keccak256(abi.encode(w, "hook", h)));
            }
            _tokensReceived(acct, 0, keccak256(abi.encode(w, 6)));
            _supportsInterface(acct, 0, IID_ERC1155_RECEIVER);
            for (uint256 v = 0; v < VIEW_KINDS; v++) {
                _view(acct, v, 0);
            }
            _closeVia(acct, before);
        }
    }

    // ===================================================================================== I-06, property tests

    /// @notice Any sequence of the entries above keeps STATE_SLOT at 0 on an uninitialized clone: ANCHORED is never
    /// set outside initialize, bits 59 and 61-63 stay 0, and the other three slots stay 0 (spec §11.3, lines
    /// 3114-3120; spec §5.5, line 1073; §5.4, line 1046).
    function testFuzz_I06_randomSequence_uninitialized_stateStaysZero(bytes32 seed) public {
        reseed(seed);
        (address acct,) = freshClone();
        _prepare(acct);
        uint256[4] memory before = snapshotSlots(acct);
        for (uint256 s = 0; s < 4; s++) {
            assertEq(before[s], 0, "precondition: a fresh clone has empty slots");
        }

        _runSequence(acct);

        uint256 st = stateOf(acct);
        assertEq(st & ANCHORED, 0, "I-06: ANCHORED set outside initialize");
        assertEq(st & UPGRADED, 0, "I-06: bit 59 set");
        assertEq(st & RESERVED_BITS, 0, "I-06: a reserved bit 61-63 set");
        assertEq(st, 0, "I-06: STATE_SLOT changed on an uninitialized clone");
        assertSlotsUnchanged(acct, before);
    }

    /// @notice Any sequence of the entries above leaves every slot of a forged anchored account byte-identical, with
    /// n 3 or 4, m from 0 to 4, LOCK on or off, either just born (the word initialize writes, updateNonce 0, salt 0)
    /// or after 1 to 65535 curve changes with salt zero or random (spec §11.3, lines 3114-3120; §5.5, line
    /// 1073; §5.4, line 1047).
    function testFuzz_I06_randomSequence_anchored_slotsByteIdentical(
        bytes32 seed,
        bool four,
        uint8 fingerprints,
        uint16 updateNonce,
        bool salted,
        bool locked
    ) public {
        reseed(seed);
        EHashOpening memory h = randomBirthOpening(four ? 4 : 3, uint8(fingerprints % 5));
        address acct;
        if (updateNonce == 0) {
            (acct,) = bornClone(h);
        } else {
            if (salted) h.salt = nextWord();
            (acct,) = anchoredClone(h, updateNonce);
        }
        if (locked) orState(acct, LOCK);
        _prepare(acct);
        uint256[4] memory before = snapshotSlots(acct);
        assertTrue((before[0] & ANCHORED) != 0, "precondition: forged state is anchored");

        _runSequence(acct);

        assertEq(stateOf(acct), before[0], "I-06: STATE_SLOT not byte-identical");
        assertSlotsUnchanged(acct, before);
    }

    // =========================================================================================== sequence driver

    /// @dev Runs 1 to MAX_STEPS random entries under one recording, then checks I-07 on the whole sequence.
    function _runSequence(address acct) private {
        uint256 steps = 1 + (uint256(nextWord()) % MAX_STEPS);
        bytes32[] memory words = new bytes32[](steps);
        // Draw before recording: nextWord writes the generator state of this contract.
        for (uint256 i = 0; i < steps; i++) {
            words[i] = nextWord();
        }
        uint256[4] memory before = _open(acct);
        for (uint256 i = 0; i < steps; i++) {
            _randomEntry(acct, words[i]);
        }
        _closeVia(acct, before);
    }

    /// @dev One entry drawn from `w`. Value-bearing entries use 0 or a positive value drawn from `w`.
    function _randomEntry(address acct, bytes32 w) private {
        uint256 kind = uint256(w) % ENTRY_KINDS;
        bytes32 sub = keccak256(abi.encode(w, "sub"));
        uint256 value = (uint256(w) >> 8) & 1 == 1 ? 1 + ((uint256(w) >> 16) % 1 ether) : 0;
        if (kind == 0) {
            _emptyCall(acct, value);
        } else if (kind == 1) {
            payable(acct).transfer(value);
        } else if (kind == 2) {
            _erc20(acct, sub);
        } else if (kind <= 5) {
            _erc721(acct, sub, kind - 3);
        } else if (kind == 6) {
            _erc1155Single(acct, sub);
        } else if (kind == 7) {
            _erc1155Batch(acct, sub);
        } else if (kind == 8) {
            _erc777(acct, sub);
        } else if (kind == 9) {
            _hook(acct, uint256(sub) % 3, value, sub);
        } else if (kind == 10) {
            _tokensReceived(acct, uint256(sub) % 3, sub);
        } else if (kind == 11) {
            _supportsInterface(acct, uint256(sub) % 3, _interfaceId(sub));
        } else if (kind == 12) {
            _view(acct, uint256(sub) % VIEW_KINDS, (uint256(sub) >> 8) % 3);
        } else if (kind == 13) {
            _unknown(acct, value, _unknownCalldata(sub));
        } else {
            _unknown(acct, value, _shortCalldata(sub));
        }
    }

    // ============================================================================================ entry helpers

    /// @dev Empty calldata: success with empty returndata (spec §5.9, line 1377).
    function _emptyCall(address acct, uint256 value) private {
        bytes memory ret = callOkValue(acct, value, "");
        assertEq(ret.length, 0, "empty calldata: returndata not empty");
    }

    function _erc20(address acct, bytes32 w) private {
        uint256 amount = 1 + (uint256(w) % 1e30);
        callOkValue(TOKEN, 0, abi.encodeCall(Erc20Fixture.transfer, (acct, amount)));
    }

    /// @dev mode 0: transferFrom (no hook); 1: safeTransferFrom without data; 2: with random data.
    function _erc721(address acct, bytes32 w, uint256 mode) private {
        uint256 id = uint256(keccak256(abi.encode(w, "nft")));
        Erc721Fixture(NFT).fixtureSetOwner(id, address(this));
        if (mode == 0) {
            callOkValue(NFT, 0, abi.encodeCall(Erc721Fixture.transferFrom, (address(this), acct, id)));
        } else if (mode == 1) {
            callOkValue(
                NFT, 0, abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", address(this), acct, id)
            );
        } else {
            callOkValue(
                NFT,
                0,
                abi.encodeWithSignature(
                    "safeTransferFrom(address,address,uint256,bytes)", address(this), acct, id, _randBytes(w, 70)
                )
            );
        }
        assertEq(Erc721Fixture(NFT).ownerOf(id), acct, "ERC-721 not received");
    }

    function _erc1155Single(address acct, bytes32 w) private {
        uint256 id = uint256(keccak256(abi.encode(w, "id")));
        uint256 amount = uint256(w) % 1e30;
        Erc1155Fixture(MULTI).fixtureSetBalance(id, address(this), BIG);
        callOkValue(
            MULTI,
            0,
            abi.encodeCall(Erc1155Fixture.safeTransferFrom, (address(this), acct, id, amount, _randBytes(w, 70)))
        );
    }

    function _erc1155Batch(address acct, bytes32 w) private {
        uint256 len = uint256(w) % 4;
        uint256[] memory ids = new uint256[](len);
        uint256[] memory amounts = new uint256[](len);
        for (uint256 i = 0; i < len; i++) {
            ids[i] = uint256(keccak256(abi.encode(w, "ids", i)));
            amounts[i] = uint256(keccak256(abi.encode(w, "amounts", i))) % 1e30;
            Erc1155Fixture(MULTI).fixtureSetBalance(ids[i], address(this), BIG);
        }
        callOkValue(
            MULTI,
            0,
            abi.encodeCall(Erc1155Fixture.safeBatchTransferFrom, (address(this), acct, ids, amounts, _randBytes(w, 70)))
        );
    }

    /// @dev The fixture calls tokensReceived on the account, its own implementer (set by _prepare).
    function _erc777(address acct, bytes32 w) private {
        uint256 amount = uint256(w) % 1e30;
        callOkValue(FUNGIBLE, 0, abi.encodeCall(Erc777Fixture.send, (acct, amount, _randBytes(w, 70))));
    }

    /// @dev which 0: onERC721Received; 1: onERC1155Received; 2: onERC1155BatchReceived. The return is exactly the
    /// 32-byte word of the constant (spec §5.9, lines 1378-1379).
    function _hook(address acct, uint256 which, uint256 value, bytes32 w) private {
        Rng memory r = Rng(w);
        address op = address(uint160(uint256(GlauxGen.word(r))));
        address from = address(uint160(uint256(GlauxGen.word(r))));
        bytes memory data = GlauxGen.randBytes(r, uint256(GlauxGen.word(r)) % 70);
        bytes memory cd;
        bytes4 magic;
        if (which == 0) {
            cd = abi.encodeCall(IGlauxAccount.onERC721Received, (op, from, uint256(GlauxGen.word(r)), data));
            magic = ERC721_MAGIC;
        } else if (which == 1) {
            cd = abi.encodeCall(
                IGlauxAccount.onERC1155Received, (op, from, uint256(GlauxGen.word(r)), uint256(GlauxGen.word(r)), data)
            );
            magic = ERC1155_MAGIC;
        } else {
            uint256 len = uint256(GlauxGen.word(r)) % 4;
            uint256[] memory ids = new uint256[](len);
            uint256[] memory values = new uint256[](len);
            for (uint256 i = 0; i < len; i++) {
                ids[i] = uint256(GlauxGen.word(r));
                values[i] = uint256(GlauxGen.word(r));
            }
            cd = abi.encodeCall(IGlauxAccount.onERC1155BatchReceived, (op, from, ids, values, data));
            magic = ERC1155_BATCH_MAGIC;
        }
        bytes memory ret = callOkValue(acct, value, cd);
        assertEq(ret, abi.encode(magic), "hook: returndata is not the 32-byte constant");
    }

    /// @dev mode 0: STATICCALL; 1: CALL with value 0 (both return empty); 2: CALL with value > 0, which reverts
    /// with empty data (spec §5.10, lines 1404-1406).
    function _tokensReceived(address acct, uint256 mode, bytes32 w) private {
        Rng memory r = Rng(w);
        bytes memory cd = abi.encodeCall(
            IGlauxAccount.tokensReceived,
            (
                address(uint160(uint256(GlauxGen.word(r)))),
                address(uint160(uint256(GlauxGen.word(r)))),
                acct,
                uint256(GlauxGen.word(r)),
                GlauxGen.randBytes(r, uint256(GlauxGen.word(r)) % 70),
                GlauxGen.randBytes(r, uint256(GlauxGen.word(r)) % 70)
            )
        );
        _probe(acct, mode, cd, "", 1 + (uint256(w) % 1 ether));
    }

    /// @dev Modes as in _tokensReceived. True only for the three announced ids (spec §5.9, lines 1379-1380).
    function _supportsInterface(address acct, uint256 mode, bytes4 id) private {
        bool expected = id == IID_ERC165 || id == IID_ERC721_RECEIVER || id == IID_ERC1155_RECEIVER;
        _probe(acct, mode, abi.encodeCall(IGlauxAccount.supportsInterface, (id)), abi.encode(expected), 1 ether);
    }

    /// @dev which 0: state(); 1: module(); 2: initHash(); 3: pqRoot(); 4: decodeValidation mode 0 on a well-formed
    /// ordinary signature with a tail; 5: isValidSignature with a malformed signature. Modes as in _tokensReceived.
    /// The expected returndata is the raw slot word (module(): address, epoch and code hash, 96 bytes), the split
    /// (prefix end, tail length, 0) for the decoder (spec §7.2, lines 1739-1742) and the negative magic for
    /// 1271 (§7.2, lines 1791-1794). Pure generators only: this runs inside the recording window.
    function _view(address acct, uint256 which, uint256 mode) private {
        bytes memory cd;
        bytes memory expected;
        if (which == 0) {
            cd = abi.encodeCall(IGlauxAccount.state, ());
            expected = abi.encode(stateOf(acct));
        } else if (which == 1) {
            uint256 m = moduleWordOf(acct);
            cd = abi.encodeCall(IGlauxAccount.module, ());
            expected = abi.encode(address(uint160(m)), uint32(m >> 160), moduleHashOf(acct));
        } else if (which == 2) {
            cd = abi.encodeCall(IGlauxAccount.initHash, ());
            expected = abi.encode(initHashOf(IMPL_ADDR));
        } else if (which == 3) {
            cd = abi.encodeCall(IGlauxAccount.pqRoot, ());
            expected = abi.encode(pqRootOf(acct));
        } else if (which == 4) {
            (bytes memory sig, uint256 prefixLen) = _ordinarySignature(keccak256(abi.encode(acct, "split")), 37);
            cd = abi.encodeCall(IGlauxAccount.decodeValidation, (0, "", sig, bytes32(0)));
            expected = abi.encode(prefixLen, uint256(37), uint256(0));
        } else {
            cd = abi.encodeCall(IGlauxAccount.isValidSignature, (keccak256(abi.encode(acct)), hex"0102"));
            expected = abi.encode(bytes4(0xffffffff));
        }
        _probe(acct, mode, cd, expected, 1 + which);
    }

    function _probe(address acct, uint256 mode, bytes memory cd, bytes memory expected, uint256 value) private {
        if (mode == 0) {
            (bool ok, bytes memory ret) = staticRaw(acct, cd);
            assertTrue(ok, "STATICCALL reverted");
            assertEq(ret, expected, "STATICCALL returndata");
        } else if (mode == 1) {
            assertEq(callOkValue(acct, 0, cd), expected, "CALL returndata");
        } else {
            expectRevertEmpty(acct, value, cd);
        }
    }

    /// @dev Row UNKNOWN: value > 0 accepts with empty returndata (step 1); value 0 reverts NoModule (step 3).
    function _unknown(address acct, uint256 value, bytes memory cd) private {
        if (value > 0) {
            bytes memory ret = callOkValue(acct, value, cd);
            assertEq(ret.length, 0, "UNKNOWN 1: returndata not empty");
        } else {
            Expect.expectRevertExact(acct, 0, cd, errNoModule());
        }
    }

    // ========================================================================================== data and world

    /// @dev An uninitialized clone, two forged anchored accounts after curve changes (n = 4 with 4 fingerprints and
    /// updateNonce 1; n = 3 with 2 fingerprints, a salt and updateNonce at its maximum) and two just-born accounts
    /// (n = 3 with m = 0, root zero; n = 4 with m = 1), in the state initialize leaves (spec §5.4, line 1047).
    function _subjects() private returns (address[] memory s) {
        s = new address[](5);
        (s[0],) = freshClone();
        (s[1],) = anchoredClone(reachableOpening(4, 4), 1);
        EHashOpening memory h = reachableOpening(3, 2);
        h.salt = nextWord();
        (s[2],) = anchoredClone(h, type(uint16).max);
        (s[3],) = bornClone(randomBirthOpening(3, 0));
        (s[4],) = bornClone(randomBirthOpening(4, 1));
        for (uint256 i = 0; i < s.length; i++) {
            _prepare(s[i]);
        }
    }

    /// @dev The account is its own ERC-777 implementer, so the fixture calls tokensReceived on it.
    function _prepare(address acct) private {
        Erc777Fixture(FUNGIBLE).fixtureSetImplementer(acct, acct);
    }

    /// @dev Fixed unknown calldata: selectors outside the known set, with and without a tail, and 1-3 bytes
    /// including prefixes of known selectors (spec §5.9, line 1383).
    function _unknownProbes() private pure returns (bytes[] memory p) {
        p = new bytes[](9);
        p[0] = hex"00000000";
        p[1] = hex"ffffffff";
        p[2] = abi.encodeWithSelector(bytes4(0xa9059cbb), RECIPIENT, uint256(1));
        p[3] = abi.encodePacked(SEL_STATE ^ bytes4(0x00000001));
        p[4] = abi.encodePacked(SEL_ON_ERC721_RECEIVED ^ bytes4(0x80000000), uint256(7), uint8(1));
        p[5] = hex"00";
        p[6] = hex"c19d";
        p[7] = hex"150b7a";
        p[8] = hex"ffffff";
        for (uint256 i = 0; i < 5; i++) {
            require(!isKnown(bytes4(p[i])), "probe selector is known");
        }
    }

    /// @dev A random selector outside the known set with a random tail of 0-99 bytes.
    function _unknownCalldata(bytes32 w) private pure returns (bytes memory) {
        bytes4 sel = bytes4(w);
        while (isKnown(sel)) {
            sel = bytes4(keccak256(abi.encode(sel)));
        }
        return abi.encodePacked(sel, _randBytes(w, 100));
    }

    /// @dev 1 to 3 random bytes.
    function _shortCalldata(bytes32 w) private pure returns (bytes memory b) {
        uint256 len = 1 + (uint256(w) % 3);
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            b[i] = w[31 - i];
        }
    }

    /// @dev One of the three announced ids, a hook or known selector that is not announced, or a random id.
    function _interfaceId(bytes32 w) private pure returns (bytes4) {
        uint256 k = uint256(w) % 6;
        if (k == 0) return IID_ERC165;
        if (k == 1) return IID_ERC721_RECEIVER;
        if (k == 2) return IID_ERC1155_RECEIVER;
        if (k == 3) return SEL_TOKENS_RECEIVED;
        if (k == 4) return ERC1155_MAGIC;
        return bytes4(keccak256(abi.encode(w, "iid")));
    }

    /// @dev A well-formed ordinary signature prefix (spec §5.6, line 1143) followed by `tailLen` bytes, drawn from `w`.
    function _ordinarySignature(bytes32 w, uint256 tailLen) private pure returns (bytes memory sig, uint256 prefixLen) {
        Rng memory r = Rng(w);
        EOpening memory o = GlauxGen.randomOpening(r);
        ESig memory s0 = GlauxGen.sig(r, o.kind0);
        ESig memory s1 = GlauxGen.sig(r, o.kind1);
        bytes memory head = GlauxEncoder.sigBody(uint40(1 + GlauxGen.next(r) % type(uint40).max), o, s0, s1);
        sig = abi.encodePacked(head, GlauxGen.randBytes(r, tailLen));
        prefixLen = head.length;
    }

    /// @dev 0 to max-1 bytes drawn from `w`.
    function _randBytes(bytes32 w, uint256 max) private pure returns (bytes memory) {
        Rng memory r = Rng(keccak256(abi.encode(w, "bytes")));
        return GlauxGen.randBytes(r, uint256(GlauxGen.word(r)) % max);
    }

    // ============================================================================================ recording

    function _open(address acct) private returns (uint256[4] memory before) {
        before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
    }

    /// @dev Direct calls to the account: no surviving write on any account and no log at all.
    function _closeDirect(address acct, uint256[4] memory before) private {
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertNoWritesAnywhere(a);
        assertNoLogs(logs);
        assertSlotsUnchanged(acct, before);
    }

    /// @dev Paths through the token fixtures, which write and log their own state: no surviving write on the
    /// account or the implementation, and no log emitted by either.
    function _closeVia(address acct, uint256[4] memory before) private {
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertNoWrites(a, acct);
        assertNoWrites(a, IMPL_ADDR);
        assertNoLogsFrom(logs, acct);
        assertNoLogsFrom(logs, IMPL_ADDR);
        assertSlotsUnchanged(acct, before);
    }

    function _assertNoWritesAnywhere(Vm.AccountAccess[] memory a) private pure {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].isWrite && !s[j].reverted) {
                    assertTrue(false, string.concat("storage write on ", vm.toString(s[j].account)));
                }
            }
        }
    }
}
