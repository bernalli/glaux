// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxEncoder, EHashOpening} from "../lib/GlauxEncoder.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
// Imported so that its artifact is always compiled: a test deploys it at Nick's address by name.
import {ReverterFixture} from "../base/fixtures/ReverterFixture.sol";

/// @notice GlauxEntry, row GlauxEntry steps 1-7 (spec 5.8, lines 1305-1324), the native birth (lines 1327-1336),
/// entry forwarding, entry rollback and birth segment (spec 11.1, lines 2840-2874), the absence of selectors in the packed entry (spec 5.8, lines
/// 1232-1234) and the absence of any ERC-1820 access during a birth (spec 5.9, line 1384).
/// @dev Births use m = 0 (zero PQ vector, pqEpoch 0): BirthPqProofs and initialize step 7 wait for the PQ study and
/// are not exercised. Every negative names the step it targets, mutates one field and checks the exact error and the
/// pre-state (code, the four account slots, balances). The factory format through EntryPoint (factory creation) is in
/// GlauxEntryFactory.t.sol.
contract GlauxEntryTest is BirthKit {
    /// @dev Spec 7.10, line 2206.
    bytes32 private constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev Spec 5.6, line 1102 and spec 5.3: n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32).
    uint256 private constant HASH_OPENING_LEN_3 = 261;
    uint256 private constant HASH_OPENING_LEN_4 = 293;
    /// @dev c(32) || birthLen(2) (spec 5.8, line 1227).
    uint256 private constant ENTRY_HEAD_LEN = 34;
    uint256 private constant VALUE = 0.25 ether;

    /// @dev A 5-byte calldata with no known selector: without a module the account reverts with NoModule() whatever
    /// the value (spec §5.9).
    bytes private constant TAIL_UNKNOWN = hex"deadbeef01";

    function setUp() public override {
        super.setUp();
        installEntry();
        // The registry has code on every chain; give it code here too, so that a path that checks for code before
        // calling it would still reach it and be seen by the state diff.
        vm.etch(ERC1820_REGISTRY, hex"00");
        vm.label(ENTRY_ADDR, "GlauxEntry");
        vm.label(ERC1820_REGISTRY, "ERC1820Registry");
    }

    // =========================================================================================================
    // GlauxEntry step 1: c(32) || birthLen(2) present and 34 + birthLen <= calldatasize, else BadEncoding
    // (spec 5.8, lines 1306-1307)
    // =========================================================================================================

    /// GlauxEntry step 1 (spec 5.8, line 1307): every calldata shorter than 34 bytes is BadEncoding, empty included,
    /// with value 0 and > 0; the account of the prefix stays absent.
    function test_ENTRY_1_calldataShorterThanHead_badEncoding_absent() public {
        BBirth memory b = _birth4(101);
        bytes memory full = entryCalldata(b.c, b.segment, "");
        for (uint256 len = 0; len < ENTRY_HEAD_LEN; len++) {
            bytes memory data = GlauxEncoder.prefix(full, len);
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, data, errBadEncoding());
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, data, errBadEncoding());
        }
        _assertAbsent(b.acct);
    }

    /// GlauxEntry step 1 (spec 5.8, line 1307): the same on an ANCHORED account; nothing of the account changes.
    function test_ENTRY_1_calldataShorterThanHead_badEncoding_anchored() public {
        BBirth memory b = _birth3(102);
        bornAccount(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        bytes memory full = entryCalldata(b.c, "", "");
        for (uint256 len = 0; len < ENTRY_HEAD_LEN; len++) {
            bytes memory data = GlauxEncoder.prefix(full, len);
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, data, errBadEncoding());
        }
        assertSlotsUnchanged(b.acct, before);
    }

    /// GlauxEntry step 1 (spec 5.8, line 1307): birthLen larger than the bytes that follow the head is BadEncoding,
    /// on an absent account, an uninitialized clone and an ANCHORED account.
    function test_ENTRY_1_birthLenBeyondCalldata_badEncoding() public {
        for (uint8 s = 0; s < 3; s++) {
            BBirth memory b = _birth4(uint256(1030) + s);
            uint256 len = b.segment.length;
            address acct = _stateFor(b, s);
            uint256[4] memory before = snapshotSlots(acct);
            // Missing 1 byte, 32 bytes, or the whole segment after the head.
            uint256[3] memory cut = [uint256(1), 32, len];
            for (uint256 k = 0; k < cut.length; k++) {
                bytes memory data = abi.encodePacked(b.c, uint16(len), GlauxEncoder.prefix(b.segment, len - cut[k]));
                expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, data, errBadEncoding());
            }
            bytes memory huge = abi.encodePacked(b.c, uint16(type(uint16).max), b.segment);
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, huge, errBadEncoding());
            assertSlotsUnchanged(acct, before);
            if (s == 0) _assertAbsent(acct);
        }
    }

    /// GlauxEntry step 1 (spec 5.8, line 1307; birth segment, spec 11.1, line 2855): any birthLen in [1, 65535] with fewer bytes
    /// after the head is BadEncoding, whatever c and the bytes are.
    function testFuzz_ENTRY_1_birthLenBeyondCalldata_badEncoding(bytes32 c, uint16 birthLen, bytes memory rest) public {
        birthLen = uint16(bound(birthLen, 1, type(uint16).max));
        vm.assume(rest.length < birthLen);
        bytes memory data = abi.encodePacked(c, birthLen, rest);
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, data, errBadEncoding());
        _assertAbsent(cloneAddress(c));
    }

    /// GlauxEntry step 1 boundary (spec 5.8, lines 1306-1307 and 1320-1322): exactly 34 bytes with birthLen 0 is a
    /// complete prefix; on an ANCHORED account Entry returns abi.encode(acct).
    function test_ENTRY_1_exactHead_anchored_returnsAddress() public {
        BBirth memory b = _birth3(104);
        bornAccount(b);
        bytes memory data = abi.encodePacked(b.c, uint16(0));
        assertEq(data.length, ENTRY_HEAD_LEN, "precondition: head length");
        assertEq(callOkValue(ENTRY_ADDR, 0, data), abi.encode(b.acct), "exact head: returndata");
    }

    // =========================================================================================================
    // GlauxEntry step 2: the segment is a complete BirthSegment with exact consumption (BadEncoding), then H.c == c
    // (BadConfig) before any signature check (spec 5.8, lines 1309-1311 and 1328)
    // =========================================================================================================

    /// GlauxEntry step 2 (spec 5.8, lines 1228-1229 and 1310; birth segment, spec 11.1, lines 2856-2858): birthLen different from
    /// the length of the complete BirthSegment (+-1, +-32, +-64, 261, 293) is BadEncoding. The bytes left after a
    /// short birthLen would be accountCallData, the bytes added to a long one stay inside the segment.
    /// Entry decodes before any creation: Nick is never called.
    function test_ENTRY_2_birthLenNotExact_badEncoding_absent() public {
        _birthLenNotExact(_birth4(201), 0);
        _birthLenNotExact(_birth3(202), 0);
    }

    /// GlauxEntry step 2: the same on an uninitialized clone (state stays 0) and on an ANCHORED account.
    function test_ENTRY_2_birthLenNotExact_badEncoding_cloneAndAnchored() public {
        _birthLenNotExact(_birth4(203), 1);
        _birthLenNotExact(_birth3(204), 2);
    }

    /// GlauxEntry step 2 (spec 5.6, line 1102; spec 5.8, line 1228): n outside {3, 4} and a proof kind outside 1-4 are
    /// grammar errors of the segment, BadEncoding, raised by Entry before creating the clone.
    function test_ENTRY_2_segmentGrammarError_badEncoding() public {
        BBirth memory b = _birth4(205);
        uint256 hoLen = HASH_OPENING_LEN_4;
        uint8[4] memory badN = [uint8(0), 2, 5, 255];
        for (uint256 k = 0; k < badN.length; k++) {
            _expectEntryFails(b.c, GlauxEncoder.withByte(b.segment, 0, badN[k]), "", b.acct, errBadEncoding(), true);
        }
        _expectEntryFails(b.c, GlauxEncoder.withByte(b.segment, hoLen, 0), "", b.acct, errBadEncoding(), true);
        _expectEntryFails(b.c, GlauxEncoder.withByte(b.segment, hoLen, 5), "", b.acct, errBadEncoding(), true);
    }

    /// GlauxEntry step 2 (spec 5.8, line 1254): pqEpoch != 0 with a zero PQ vector is not canonical: BadEncoding, even
    /// though c no longer matches (grammar comes before the binding).
    function test_ENTRY_2_epochWithZeroVector_badEncoding() public {
        BBirth memory b = _birth3(206);
        // pqEpoch is the 4 bytes after n and the n slot hashes; set its last byte to 1.
        uint256 epochLast = 1 + 32 * uint256(b.n) + 3;
        _expectEntryFails(b.c, GlauxEncoder.withByte(b.segment, epochLast, 1), "", b.acct, errBadEncoding(), true);
    }

    /// GlauxEntry step 2 (spec 5.8, line 1311): a well-formed segment whose H.c differs from c is BadConfig, on the
    /// absent account of c, without creating it.
    function test_ENTRY_2_commitmentMismatch_badConfig_absent() public {
        BBirth memory b = _birth4(207);
        bytes32 other = b.c ^ bytes32(uint256(1));
        _expectEntryFails(other, b.segment, "", cloneAddress(other), errBadConfig(), true);
        _assertAbsent(b.acct);
    }

    /// GlauxEntry step 2 (spec 5.8, lines 1311 and 1328): the binding is checked BEFORE any signature: every proof is
    /// broken (signed on another index) and c is wrong, and the outcome is still BadConfig, not BadAuth.
    function test_ENTRY_2_commitmentMismatch_beforeSignatures_badConfig() public {
        BBirth memory b = _birth4(208);
        _breakAllSignatures(b);
        bytes32 other = keccak256(abi.encode(b.c));
        _expectEntryFails(other, b.segment, "", cloneAddress(other), errBadConfig(), true);
        // Control: with the right c the same broken segment reaches the signatures (INIT step 6).
        _expectEntryFails(b.c, b.segment, "", b.acct, errBadAuth(), false);
    }

    /// GlauxEntry step 2 (spec 5.8, line 1311): c of an existing uninitialized clone with the segment of another birth
    /// is BadConfig; the clone stays at state 0.
    function test_ENTRY_2_commitmentMismatch_badConfig_clone() public {
        BBirth memory b = _birth3(209);
        BBirth memory other = _birth4(210);
        createClone(b.c);
        _expectEntryFails(b.c, other.segment, "", b.acct, errBadConfig(), false);
        assertEq(stateOf(b.acct), 0, "clone initialized");
    }

    /// GlauxEntry steps 2 and 5 (spec 5.8, lines 1330-1331): on an ANCHORED account a segment of another birth is
    /// BadConfig and a grammar error is BadEncoding; nothing of the account changes.
    function test_ENTRY_2_anchored_mismatchAndGrammar_rejected() public {
        BBirth memory b = _birth4(211);
        bornAccount(b);
        BBirth memory other = _birth3(212);
        _expectEntryFails(b.c, other.segment, "", b.acct, errBadConfig(), false);
        _expectEntryFails(b.c, GlauxEncoder.withByte(b.segment, 0, 5), "", b.acct, errBadEncoding(), false);
        bytes memory truncated = GlauxEncoder.prefix(b.segment, b.segment.length - 1);
        _expectEntryFails(b.c, truncated, "", b.acct, errBadEncoding(), false);
    }

    // =========================================================================================================
    // GlauxEntry step 3: absent account. birthLen != 0 (BadEncoding), Nick creates the clone with its revert bubbled,
    // code present afterwards (BadState) (spec §5.8; entry revert propagation)
    // =========================================================================================================

    /// GlauxEntry step 3 (spec 5.8, line 1313): absent account with birthLen 0 is BadEncoding, with and without
    /// accountCallData, value 0 and > 0; nothing is created.
    function test_ENTRY_3_absent_birthLenZero_badEncoding() public {
        bytes32 c = keccak256("glaux.test.entry.absent");
        address acct = cloneAddress(c);
        _expectEntryFails(c, "", "", acct, errBadEncoding(), true);
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(c, "", ""), errBadEncoding());
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(c, "", TAIL_UNKNOWN), errBadEncoding());
        _assertAbsent(acct);
    }

    /// GlauxEntry step 3 (spec 5.8, line 1314; entry revert propagation): a Nick call that reverts is bubbled byte for byte, empty
    /// and not 32-byte aligned data included, and nothing remains.
    /// @dev A real Nick reverts only when CREATE2 fails, which a fresh salt does not produce; the reverting Nick is
    /// placed at Nick's address to isolate the bubbling.
    function test_ENTRY_3_nickReverts_bubbledUnchanged() public {
        BBirth memory b = _birth4(301);
        // Empty, 1 byte, 5 bytes and 33 bytes: none of them 32-byte aligned except the empty one.
        bytes[4] memory reverts =
            [bytes(""), bytes(hex"aa"), bytes(hex"0102030405"), abi.encodePacked(keccak256("x"), hex"07")];
        for (uint256 k = 0; k < reverts.length; k++) {
            deployCodeTo("ReverterFixture.sol:ReverterFixture", abi.encode(reverts[k]), NICK);
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(b.c, b.segment, ""), reverts[k]);
            _assertAbsent(b.acct);
        }
    }

    /// GlauxEntry step 3 (spec 5.8, line 1315): a Nick call that succeeds without leaving code at acct is BadState.
    function test_ENTRY_3_nickSucceedsWithoutCode_badState() public {
        BBirth memory b = _birth3(302);
        // STOP, then RETURN of 32 zero bytes.
        bytes[2] memory nicks = [bytes(hex"00"), bytes(hex"60206000f3")];
        for (uint256 k = 0; k < nicks.length; k++) {
            vm.etch(NICK, nicks[k]);
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(b.c, b.segment, ""), errBadState());
            _assertAbsent(b.acct);
        }
    }

    // =========================================================================================================
    // GlauxEntry step 4: ANCHORED off. birthLen != 0 (BadEncoding), then initialize with value 0 and its revert bubbled
    // (spec 5.8, lines 1316-1318; INIT steps 1-8)
    // =========================================================================================================

    /// GlauxEntry step 4 (spec 5.8, line 1317): an uninitialized clone with birthLen 0 is BadEncoding, with and without
    /// accountCallData; the clone stays at state 0.
    function test_ENTRY_4_uninitializedClone_birthLenZero_badEncoding() public {
        (address acct, bytes32 c) = freshClone();
        uint256[4] memory before = snapshotSlots(acct);
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(c, "", ""), errBadEncoding());
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(c, "", ""), errBadEncoding());
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(c, "", TAIL_UNKNOWN), errBadEncoding());
        assertSlotsUnchanged(acct, before);
    }

    /// INIT step 3 through Entry (spec 5.8, lines 1254 and 1318): salt != 0 is BadConfig, bubbled unchanged; on
    /// an absent account the clone created in the same transaction is undone.
    function test_ENTRY_4_initSaltNonZero_badConfig_bubbled() public {
        for (uint8 s = 0; s < 2; s++) {
            BBirth memory b = _birth4(uint256(401) + s);
            b.h.salt = bytes32(uint256(1));
            _rebind(b);
            _expectBirthFails(b, s, errBadConfig());
        }
    }

    /// INIT step 5 through Entry (spec 5.8, line 1256): a proof key whose slotHash differs from slotHash[j] is
    /// BadConfig, bubbled unchanged.
    function test_ENTRY_4_initSlotHashMismatch_badConfig_bubbled() public {
        for (uint8 s = 0; s < 2; s++) {
            BBirth memory b = _birth3(uint256(403) + s);
            b.h.slotHashes[1] = keccak256(abi.encode("glaux.test.entry.otherSlot", s));
            _rebind(b);
            _expectBirthFails(b, s, errBadConfig());
        }
    }

    /// INIT step 5 through Entry (spec 5.8, line 1256): a kind 3 key equal to the zero address is BadConfig even
    /// when slotHash[j] commits to it.
    function test_ENTRY_4_initZeroAddress_badConfig_bubbled() public {
        BBirth memory b = makeBirth(4, [uint8(1), 3, 2, 4], 405);
        BKey memory zero = BKey({kind: 3, sk: 0, key: abi.encodePacked(address(0))});
        // A well-formed kind 3 signature: the zero-address check comes before any signature check.
        bytes memory sig = signCurve(b.keys[1], b.acct, birthDigest(b.c, 1, slotHashOf(b.keys[1])));
        b.keys[1] = zero;
        b.h.slotHashes[1] = slotHashOf(zero);
        b.proofs[1] = curveProof(zero, sig);
        _rebind(b);
        _expectBirthFails(b, 0, errBadConfig());
    }

    /// INIT step 5 through Entry (spec 5.8, lines 1257-1258): the same key in two places is Duplicate, with equal
    /// kinds and across kinds of the same curve (3/4 and 1/2), all proofs valid.
    function test_ENTRY_4_initDuplicate_bubbled() public {
        uint8[2][3] memory pairs = [[uint8(3), 3], [uint8(3), 4], [uint8(1), 2]];
        for (uint256 p = 0; p < pairs.length; p++) {
            BKey[4] memory keys;
            keys[0] = makeKey(pairs[p][0], 4100 + p);
            keys[1] = BKey({kind: pairs[p][1], sk: keys[0].sk, key: keys[0].key});
            keys[2] = makeKey(2, 4200 + p);
            assertTrue(sameMaterial(keys[0], keys[1]), "precondition: same material");
            BBirth memory b = _birthWithKeys(3, keys);
            _expectBirthFails(b, uint8(p % 2), errDuplicate());
        }
    }

    /// INIT step 6 through Entry (spec 5.8, line 1261): a proof signed on another index, or under the key of
    /// another place, is BadAuth, bubbled unchanged; one test per kind of the broken place.
    function test_ENTRY_4_initWrongSignature_badAuth_bubbled() public {
        for (uint8 j = 0; j < 4; j++) {
            BBirth memory b = _birthAll4(uint256(406) + j);
            BKey memory k = b.keys[j];
            uint8 otherIndex = (j + 1) % 4;
            b.proofs[j] = curveProof(k, signCurve(k, b.acct, birthDigest(b.c, otherIndex, slotHashOf(k))));
            b.segment = rebuildSegment(b);
            _expectBirthFails(b, j % 2, errBadAuth());
        }
        // Under another key of the same kind: the slotHash stays, the signer does not.
        BBirth memory c3 = makeBirth(3, [uint8(3), 4, 1, 0], 410);
        BKey memory stranger = makeKey(3, 411);
        c3.proofs[0] =
            curveProof(c3.keys[0], signCurve(stranger, c3.acct, birthDigest(c3.c, 0, slotHashOf(c3.keys[0]))));
        c3.segment = rebuildSegment(c3);
        _expectBirthFails(c3, 1, errBadAuth());
    }

    // =========================================================================================================
    // GlauxEntry step 5: account already ANCHORED. Grammar and H.c == c only; no birth signature re-check and no
    // rewrite of the authority (spec 5.8, lines 1319 and 1330-1331)
    // =========================================================================================================

    /// GlauxEntry step 5 (spec 5.8, lines 1330-1331): a segment with every signature broken but complete grammar and
    /// H.c == c passes on an ANCHORED account: no initialize call, no storage write, no Configured.
    function test_ENTRY_5_anchored_brokenSignatures_passes_noRewrite() public {
        BBirth memory b = _birth4(501);
        bornAccount(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        _breakAllSignatures(b);

        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(ret, abi.encode(b.acct), "returndata");
        assertSlotsUnchanged(b.acct, before);
        assertNoWrites(a, b.acct);
        assertNoLogsFrom(logs, b.acct);
        assertEq(_callsFromEntry(a, b.acct), 0, "a CALL reached the anchored account");
    }

    /// GlauxEntry step 5 (spec 5.8, line 1331): after a forged curve change (updateNonce 7) the original birth segment
    /// still passes and does not restore the birth authority; with value > 0 the value is credited.
    function test_ENTRY_5_anchoredRotated_oldSegment_noAuthorityRewrite() public {
        BBirth memory b = _birth3(502);
        createClone(b.c);
        forgeAnchor(b.acct, b.c, bytes32(0), 7);
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 bal = b.acct.balance;
        bytes memory ret = callOkValue(ENTRY_ADDR, VALUE, entryCalldata(b.c, b.segment, ""));
        assertEq(ret, abi.encode(b.acct), "returndata");
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, bal + VALUE, "value not credited");
    }

    // =========================================================================================================
    // Native birth, positive (spec 5.8, lines 1327-1336) and GlauxEntry step 6 (no accountCallData, lines 1320-1322)
    // =========================================================================================================

    /// Spec 5.8, lines 1327-1328 and GlauxEntry steps 3-6: absent account, n = 4 with kinds 1-4: clone created,
    /// initialize run and ANCHORED in the same transaction; returns abi.encode(acct); one Configured.
    function test_ENTRY_6_absent_n4_born_returnsAddress() public {
        _birthNoTail(_birthAll4(601), 0);
    }

    /// The same with n = 3 and kinds 2, 4, 3.
    function test_ENTRY_6_absent_n3_born_returnsAddress() public {
        _birthNoTail(_birthAll3(602), 0);
    }

    /// Spec 5.8, lines 1335-1336: a clone created earlier by a third party through Nick is born natively.
    function test_ENTRY_6_thirdPartyClone_bornNatively() public {
        BBirth memory b = _birthAll4(603);
        vm.prank(CALLER);
        (bool ok,) = NICK.call(abi.encodePacked(b.c, cloneInitCode(IMPL_ADDR)));
        assertTrue(ok, "precondition: third-party clone");
        assertEq(stateOf(b.acct), 0, "precondition: clone at state 0");
        _birthNoTail(b, 0);
    }

    /// GlauxEntry step 6 (spec 5.8, line 1321; DS-35, line 1333): no accountCallData and msg.value > 0: exactly one CALL
    /// with the value and empty data, the value credited, abi.encode(acct) returned.
    function test_ENTRY_6_absent_valuePositive_creditedWithEmptyCall() public {
        _birthNoTail(makeBirth(3, [uint8(1), 2, 3, 0], 604), VALUE);
    }

    /// Spec 5.8, line 1332: a balance received before the birth does not block it and is kept.
    function test_ENTRY_6_prefundedAccount_bornAndBalanceKept() public {
        BBirth memory b = _birth4(605);
        vm.deal(b.acct, 3 ether);
        _birthNoTail(b, VALUE);
        assertEq(b.acct.balance, 3 ether + VALUE, "prior balance not kept");
    }

    /// GlauxEntry step 6 (spec 5.8, lines 1320-1322): on an ANCHORED account without segment, value 0 makes no CALL to
    /// the account and value > 0 makes exactly one CALL with empty data.
    function test_ENTRY_6_anchored_noSegment_creditOnlyWithValue() public {
        BBirth memory b = _birth3(606);
        bornAccount(b);
        bytes memory data = entryCalldata(b.c, "", "");

        startDiff();
        assertEq(callOkValue(ENTRY_ADDR, 0, data), abi.encode(b.acct), "returndata, value 0");
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(_callsFromEntry(a, b.acct), 0, "CALL with value 0");

        uint256 bal = b.acct.balance;
        startDiff();
        assertEq(callOkValue(ENTRY_ADDR, VALUE, data), abi.encode(b.acct), "returndata, value > 0");
        a = stopDiff();
        assertEq(_callsFromEntry(a, b.acct), 1, "credit CALLs");
        assertEq(_countForward(a, b.acct, "", VALUE), 1, "credit CALL with empty data and the value");
        assertEq(b.acct.balance, bal + VALUE, "value not credited");
    }

    // =========================================================================================================
    // GlauxEntry step 7 and entry forwarding: one forwarding CALL with value = msg.value and data = accountCallData; returndata
    // unchanged byte for byte (spec 5.8, lines 1323-1324; DS-35; R-ENTRY-1; spec 11.1, lines 2840-2844)
    // =========================================================================================================

    /// entry forwarding (spec 11.1, lines 2840-2844), ANCHORED account, value > 0: one CALL with the whole value and the data
    /// unchanged; a payable hook accepts the value and its answer comes back, and the balance grows by exactly
    /// msg.value. Calldata without a known selector reverts with NoModule() at value > 0 too (spec §5.9): the revert
    /// is propagated and the value stays with the sender.
    function test_F22_anchored_valuePositive_oneForwardCall_unknownNoModule() public {
        BBirth memory b = _birth4(701);
        bornAccount(b);
        assertFalse(_isPackedKnown(bytes4(TAIL_UNKNOWN)), "precondition: unknown selector");
        uint256 bal = b.acct.balance;
        bytes memory hook = abi.encodeWithSelector(SEL_ON_ERC721_RECEIVED, CALLER, CALLER, uint256(1), bytes(""));

        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, VALUE, entryCalldata(b.c, "", hook));
        Vm.AccountAccess[] memory a = stopDiff();

        assertEq(ret, abi.encode(ERC721_MAGIC), "hook returndata");
        assertEq(_callsFromEntry(a, b.acct), 1, "forwarding CALLs");
        assertEq(_countForward(a, b.acct, hook, VALUE), 1, "forwarding CALL data or value");
        assertEq(b.acct.balance, bal + VALUE, "balance delta");

        uint256[4] memory before = snapshotSlots(b.acct);
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(b.c, "", TAIL_UNKNOWN), errNoModule());
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, bal + VALUE, "unknown selector credited the value");
    }

    /// entry forwarding, ANCHORED account, value 0: the returndata of state() and module() (32 and 96 bytes) comes back equal
    /// to the account's own answer to the same calldata; one forwarding CALL each.
    function test_F22_anchored_valueZero_viewReturndataUnchanged() public {
        BBirth memory b = _birth3(702);
        bornAccount(b);
        bytes[2] memory tails = [abi.encodeWithSelector(SEL_STATE), abi.encodeWithSelector(SEL_MODULE)];
        for (uint256 k = 0; k < tails.length; k++) {
            (bool okDirect, bytes memory direct) = staticRaw(b.acct, tails[k]);
            assertTrue(okDirect, "precondition: direct view call");
            startDiff();
            bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, "", tails[k]));
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(ret, direct, "returndata differs from the account's");
            assertEq(_callsFromEntry(a, b.acct), 1, "forwarding CALLs");
            assertEq(_countForward(a, b.acct, tails[k], 0), 1, "forwarding CALL data or value");
        }
    }

    /// entry forwarding and GlauxEntry steps 3-4 and 7: absent account, accountCallData = onERC721Received, value > 0: initialize
    /// (value 0) then exactly ONE forwarding CALL with the value; no separate credit CALL; the hook answer returned.
    function test_F22_absent_birthAndHook_valuePositive_oneForwardCall() public {
        BBirth memory b = _birthAll4(703);
        bytes memory tail = abi.encodeWithSelector(SEL_ON_ERC721_RECEIVED, CALLER, CALLER, uint256(1), bytes(""));

        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, VALUE, entryCalldata(b.c, b.segment, tail));
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(ret, abi.encode(ERC721_MAGIC), "hook returndata");
        _assertBorn(b);
        _assertConfiguredOnce(logs, b);
        assertEq(b.acct.balance, VALUE, "balance delta");
        assertEq(_callsFromEntry(a, b.acct), 2, "CALLs from Entry: initialize and one forward");
        (bool initFound, uint256 initAt) = _findCall(a, ENTRY_ADDR, b.acct, initCalldata(b.segment), 0);
        (bool fwdFound, uint256 fwdAt) = _findCall(a, ENTRY_ADDR, b.acct, tail, VALUE);
        assertTrue(initFound, "initialize CALL with value 0");
        assertTrue(fwdFound, "forwarding CALL with the value");
        assertLt(initAt, fwdAt, "forward before initialize");
        assertEq(_countForward(a, b.acct, "", VALUE), 0, "separate credit CALL");
    }

    /// entry forwarding, absent account, value 0, n = 3: birth and state() forwarded in one transaction; the returndata is the
    /// born state word.
    function test_F22_absent_birthAndView_valueZero() public {
        BBirth memory b = _birth3(704);
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, abi.encodeWithSelector(SEL_STATE)));
        _assertBorn(b);
        (, bytes memory direct) = staticRaw(b.acct, abi.encodeWithSelector(SEL_STATE));
        assertEq(ret, direct, "state() returndata");
    }

    /// R-ENTRY-1 (spec 5.8, line 1324; entry forwarding, spec 11.1, line 2844): arbitrary returndata of the forwarded CALL,
    /// empty and not 32-byte aligned included, comes back byte for byte.
    /// @dev The account semantics give only a few returndata shapes; the forwarded CALL is mocked to isolate
    /// Entry's copy of the returndata. The mock is keyed on the exact calldata and value of the forward.
    function testFuzz_F22_returndataUnchanged(bytes memory returned, uint96 value, uint8 tailSeed) public {
        BBirth memory b = _birth3(705);
        bornAccount(b);
        bytes memory tail = abi.encodePacked(bytes1(0xee), bytes32(uint256(tailSeed)));
        vm.deal(address(this), uint256(value) + 1 ether);
        vm.mockCall(b.acct, uint256(value), tail, returned);
        bytes memory ret = callOkValue(ENTRY_ADDR, value, entryCalldata(b.c, "", tail));
        assertEq(ret, returned, "returndata changed");
    }

    /// R-ENTRY-1: the fixed shapes 0, 1, 31, 33 and 100 bytes.
    function test_F22_returndataShapes_unchanged() public {
        BBirth memory b = _birth4(706);
        bornAccount(b);
        uint256[5] memory lens = [uint256(0), 1, 31, 33, 100];
        for (uint256 k = 0; k < lens.length; k++) {
            bytes memory returned = _bytesOf(lens[k], k);
            bytes memory tail = abi.encodePacked(bytes1(0xee), uint8(k));
            vm.mockCall(b.acct, uint256(0), tail, returned);
            assertEq(callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, "", tail)), returned, "returndata changed");
        }
    }

    // =========================================================================================================
    // entry rollback: the forwarded CALL reverts: revertdata unchanged, the whole transaction undone, creation and initialize
    // included (spec 5.8, lines 1323 and 1329; spec 11.1, lines 2845-2849)
    // =========================================================================================================

    /// entry rollback on an ANCHORED account: NoModule() (4 bytes, value 0, spec 5.9, line 1382) and the empty revert of a
    /// view called with value (spec 5.10, line 1406) are propagated unchanged; slots and balances unchanged.
    function test_F23_anchored_accountReverts_propagatedUnchanged() public {
        BBirth memory b = _birth4(801);
        bornAccount(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(b.c, "", hex"01"), errNoModule());
        expectRevertExactKeepsBalances(
            ENTRY_ADDR, VALUE, entryCalldata(b.c, "", abi.encodeWithSelector(SEL_STATE)), bytes("")
        );
        assertSlotsUnchanged(b.acct, before);
    }

    /// entry rollback on an absent account (spec §5.8, line 1329; §11.1, lines 2845-2848): birth and forward roll back.
    /// @dev Foundry 1.7.1 records attempted LOGs even after rollback. Persistent-event absence needs a failed
    /// transaction receipt; getRecordedLogs() cannot prove it.
    function test_F23_absent_forwardReverts_birthUndone() public {
        BBirth memory b = _birth3(802);
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 balance = b.acct.balance;
        vm.recordLogs();
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, hex"01"), errNoModule());
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, balance, "account balance changed");
        _assertAbsent(b.acct);
        expectRevertExactKeepsBalances(
            ENTRY_ADDR, VALUE, entryCalldata(b.c, b.segment, abi.encodeWithSelector(SEL_STATE)), bytes("")
        );
        vm.getRecordedLogs(); // Trace observations include the rolled-back Configured logs.
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, balance, "account balance changed");
        _assertAbsent(b.acct);
    }

    /// entry rollback (spec §11.1, lines 2845-2848): initialize rolls back; the pre-existing clone is unchanged.
    function test_F23_clone_forwardReverts_initializeUndone() public {
        BBirth memory b = _birth4(803);
        createClone(b.c);
        uint256[4] memory before = snapshotSlots(b.acct);
        bytes32 codeHash = keccak256(b.acct.code);
        uint256 balance = b.acct.balance;
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, TAIL_UNKNOWN), errNoModule());
        assertSlotsUnchanged(b.acct, before);
        assertEq(keccak256(b.acct.code), codeHash, "clone code changed");
        assertEq(b.acct.balance, balance, "clone balance changed");
    }

    /// entry rollback (spec 11.1, line 2848): arbitrary revertdata of the forwarded CALL, empty and not aligned included, is
    /// propagated byte for byte; with a birth in the same transaction nothing of the birth remains.
    /// @dev The forwarded CALL is mocked to revert with the generated data (the account alone produces only a few
    /// revert shapes).
    function testFuzz_F23_revertdataUnchanged_birthUndone(bytes memory revertData, uint96 value) public {
        BBirth memory b = _birth4(804);
        bytes memory tail = hex"ee0102";
        // The mock must not catch the initialize call of step 4.
        assertTrue(bytes3(SEL_INIT) != bytes3(tail), "precondition: SEL_INIT starts with the tail");
        vm.deal(address(this), uint256(value) + 1 ether);
        vm.mockCallRevert(b.acct, uint256(value), tail, revertData);
        // Foundry inserts STOP at an empty mock target; restore the absent-account precondition.
        vm.etch(b.acct, "");
        assertEq(b.acct.code.length, 0, "precondition: account absent before Entry");
        expectRevertExactKeepsBalances(ENTRY_ADDR, value, entryCalldata(b.c, b.segment, tail), revertData);
        _assertAbsent(b.acct);
    }

    /// entry rollback, the same on an ANCHORED account for the fixed shapes 0, 1, 4, 31 and 33 bytes.
    function test_F23_revertdataShapes_anchored_unchanged() public {
        BBirth memory b = _birth3(805);
        bornAccount(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256[5] memory lens = [uint256(0), 1, 4, 31, 33];
        for (uint256 k = 0; k < lens.length; k++) {
            bytes memory revertData = _bytesOf(lens[k], 100 + k);
            bytes memory tail = abi.encodePacked(bytes1(0xee), uint8(k));
            vm.mockCallRevert(b.acct, VALUE, tail, revertData);
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(b.c, "", tail), revertData);
        }
        assertSlotsUnchanged(b.acct, before);
    }

    // =========================================================================================================
    // birth segment: the bytes after BirthSegment are always accountCallData, whoever the caller is; no caller check, no
    // selector (spec 5.8, lines 1232-1236; spec 11.1, line 2862)
    // =========================================================================================================

    /// birth segment and FAC (spec 5.8, lines 1232-1234): the same calldata from every caller (this contract, SenderCreator,
    /// EntryPoint, a contract-less address, another address) is a birth plus the forward of state(): the
    /// returndata is the account's, never abi.encode(acct) (spec 5.8, line 1236).
    function test_F24_anyCaller_birthAndTail_tailForwarded() public {
        address[5] memory callers = [address(this), SENDER_CREATOR, ENTRYPOINT, ORIGIN, CALLER];
        for (uint256 k = 0; k < callers.length; k++) {
            BBirth memory b = _birth3(uint256(901 + k));
            bytes memory data = entryCalldata(b.c, b.segment, abi.encodeWithSelector(SEL_STATE));
            vm.deal(callers[k], 1 ether);
            vm.prank(callers[k]);
            (bool ok, bytes memory ret) = ENTRY_ADDR.call(data);
            assertTrue(ok, "birth with tail failed for a caller");
            _assertBorn(b);
            (, bytes memory direct) = staticRaw(b.acct, abi.encodeWithSelector(SEL_STATE));
            assertEq(ret, direct, "returndata is not the account's");
            assertTrue(keccak256(ret) != keccak256(abi.encode(b.acct)), "tail ignored");
        }
    }

    /// birth segment on an ANCHORED account from every caller, value > 0: the tail is forwarded with the value; a
    /// payable hook credits it, and calldata without a known selector reverts with NoModule() for every caller
    /// (spec §5.9), leaving the balances unchanged.
    function test_F24_anyCaller_anchored_tailForwardedWithValue() public {
        BBirth memory b = _birth4(906);
        bornAccount(b);
        bytes memory hook = abi.encodeWithSelector(SEL_ON_ERC721_RECEIVED, CALLER, CALLER, uint256(1), bytes(""));
        address[5] memory callers = [address(this), SENDER_CREATOR, ENTRYPOINT, ORIGIN, CALLER];
        for (uint256 k = 0; k < callers.length; k++) {
            uint256 bal = b.acct.balance;
            vm.deal(callers[k], 2 * VALUE);
            vm.prank(callers[k]);
            (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: VALUE}(entryCalldata(b.c, "", hook));
            assertTrue(ok, "forward failed for a caller");
            assertEq(ret, abi.encode(ERC721_MAGIC), "hook returndata");
            assertEq(b.acct.balance, bal + VALUE, "value not credited");

            vm.prank(callers[k]);
            (ok, ret) = ENTRY_ADDR.call{value: VALUE}(entryCalldata(b.c, "", TAIL_UNKNOWN));
            assertFalse(ok, "unknown selector with value accepted for a caller");
            assertEq(ret, errNoModule(), "unknown selector revert data");
            assertEq(b.acct.balance, bal + VALUE, "unknown selector credited the value");
            assertEq(callers[k].balance, VALUE, "caller lost the value of the refused call");
        }
    }

    /// birth segment (spec 11.1, line 2862): a tail that looks like more birth data (a further curve proof, a whole second
    /// HashOpening) is accountCallData: forwarded verbatim, never parsed as part of the prefix. Without a known
    /// selector and without a module the account answers NoModule() at value > 0 (spec §5.9), which reverts the birth
    /// with it.
    function test_F24_tailLookingLikeSegment_isAccountCallData() public {
        BBirth memory other = _birth3(908);
        bytes[2] memory tails = [other.proofs[0], encodeHashOpening(other.h)];
        for (uint256 k = 0; k < tails.length; k++) {
            BBirth memory fresh = _birth4(909 + k);
            assertFalse(_isPackedKnown(bytes4(tails[k])), "precondition: tail starts with a known selector");
            startDiff();
            (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: VALUE}(entryCalldata(fresh.c, fresh.segment, tails[k]));
            Vm.AccountAccess[] memory a = stopDiff();
            assertFalse(ok, "unknown tail with value accepted");
            assertEq(ret, errNoModule(), "tail revert data");
            _assertAbsent(fresh.acct);
            (bool found,) = _findCall(a, ENTRY_ADDR, fresh.acct, tails[k], VALUE);
            assertTrue(found, "tail not forwarded verbatim");
        }
    }

    /// birth segment: any tail is forwarded exactly; the mocked account answers only to that calldata and value.
    function testFuzz_F24_anyTail_forwardedVerbatim(bytes memory tail, uint96 value) public {
        vm.assume(tail.length > 0);
        // Keep the mock away from the state() read of step 4 (selector 0xc19d93fb).
        vm.assume(tail[0] != bytes1(0xc1));
        BBirth memory b = _birth3(910);
        bornAccount(b);
        vm.deal(address(this), uint256(value) + 1 ether);
        bytes memory marker = abi.encode(keccak256(tail), uint256(value));
        vm.mockCall(b.acct, uint256(value), tail, marker);
        assertEq(callOkValue(ENTRY_ADDR, value, entryCalldata(b.c, "", tail)), marker, "tail not forwarded");
    }

    // =========================================================================================================
    // PACKED-NO-SELECTOR: Entry has no selector. A c whose first 4 bytes equal any known selector has the outcome
    // of any other c (spec 5.8, lines 1232-1233)
    // =========================================================================================================

    /// PACKED-NO-SELECTOR, absent account, birthLen 0: BadEncoding (GlauxEntry step 3) for every selector-prefixed c,
    /// as for a random c; with and without a tail.
    function test_PACKED_selectorPrefixedC_absent_birthLenZero_badEncoding() public {
        bytes4[] memory sels = _packedSelectors();
        for (uint256 k = 0; k < sels.length; k++) {
            bytes32 c = _withSelector(sels[k], k);
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(c, "", ""), errBadEncoding());
            expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, entryCalldata(c, "", TAIL_UNKNOWN), errBadEncoding());
            _assertAbsent(cloneAddress(c));
        }
    }

    /// PACKED-NO-SELECTOR with a well-formed segment: BadConfig (GlauxEntry step 2) for every selector-prefixed c, as
    /// for a random c.
    function test_PACKED_selectorPrefixedC_withSegment_badConfig() public {
        BBirth memory b = _birth4(1001);
        bytes4[] memory sels = _packedSelectors();
        bytes32 random = keccak256("glaux.test.entry.randomC");
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(random, b.segment, ""), errBadConfig());
        for (uint256 k = 0; k < sels.length; k++) {
            bytes32 c = _withSelector(sels[k], k);
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(c, b.segment, ""), errBadConfig());
            _assertAbsent(cloneAddress(c));
        }
        _assertAbsent(b.acct);
    }

    /// PACKED-NO-SELECTOR: a bare selector (4 bytes) and a selector with one ABI word (36 bytes, birthLen 0 on an
    /// absent account) are BadEncoding, by CALL and by STATICCALL: no view answers.
    function test_PACKED_bareSelectorCalls_badEncoding() public {
        bytes4[] memory sels = _packedSelectors();
        for (uint256 k = 0; k < sels.length; k++) {
            bytes memory bare = abi.encodePacked(sels[k]);
            bytes memory withWord = abi.encodeWithSelector(sels[k], uint256(0));
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, bare, errBadEncoding());
            expectRevertExactKeepsBalances(ENTRY_ADDR, 0, withWord, errBadEncoding());
            (bool ok, bytes memory ret) = staticRaw(ENTRY_ADDR, withWord);
            assertFalse(ok, "STATICCALL answered");
            assertEq(ret, errBadEncoding(), "STATICCALL revert data");
        }
    }

    /// PACKED-NO-SELECTOR on an ANCHORED account whose c starts with a selector, birthLen 0 (spec 5.8, line 1229):
    /// the tail reaches the account (state() returndata) and without a tail the value is credited.
    function test_PACKED_selectorPrefixedC_anchored_birthLenZero_forwards() public {
        bytes4[] memory sels = _packedSelectors();
        for (uint256 k = 0; k < sels.length; k++) {
            bytes32 c = _withSelector(sels[k], k);
            address acct = createClone(c);
            forgeAnchor(acct, c, bytes32(0), 1);
            (, bytes memory direct) = staticRaw(acct, abi.encodeWithSelector(SEL_STATE));
            bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(c, "", abi.encodeWithSelector(SEL_STATE)));
            assertEq(ret, direct, "tail not forwarded");
            uint256 bal = acct.balance;
            assertEq(callOkValue(ENTRY_ADDR, VALUE, entryCalldata(c, "", "")), abi.encode(acct), "returndata");
            assertEq(acct.balance, bal + VALUE, "value not credited");
        }
    }

    // Spec 5.8 defines these errors in initialize steps 1-3 and uses BadEncoding for malformed Entry calldata.
    bytes32 private constant ABI_BAD_CONFIG = keccak256("BadConfig");
    bytes32 private constant ABI_BAD_ENCODING = keccak256("BadEncoding");
    bytes32 private constant ABI_BAD_STATE = keccak256("BadState");

    /// @dev Upper bound on the Entry ABI entries the test reads; an ABI with more entries fails the test.
    uint256 private constant ABI_MAX_ENTRIES = 64;
    /// @dev Codes returned by _abiEntryCode, used as indexes into the per-kind counters.
    uint256 private constant ABI_CONSTRUCTOR = 0;
    uint256 private constant ABI_FALLBACK = 1;
    uint256 private constant ABI_ERROR_BAD_CONFIG = 2;
    uint256 private constant ABI_ERROR_BAD_ENCODING = 3;
    uint256 private constant ABI_ERROR_BAD_STATE = 4;

    /// @notice The Entry ABI contains one constructor, one fallback, and the exact error set from spec 5.8.
    function test_PACKED_entryArtifact_hasNoFunctions() public view {
        string memory artifact = vm.readFile(vm.getArtifactPathByCode(vm.getCode("GlauxEntry.sol:GlauxEntry")));
        // One counter per code returned by _abiEntryCode; the helpers keep the loop under the legacy stack limit.
        uint256[5] memory counts;
        for (uint256 i = 0; i <= ABI_MAX_ENTRIES; i++) {
            string memory path = string.concat(".abi[", vm.toString(i), "]");
            if (!vm.keyExistsJson(artifact, path)) break;
            if (i == ABI_MAX_ENTRIES) revert("Entry ABI exceeds 64 entries");
            counts[_abiEntryCode(artifact, path)]++;
        }
        assertEq(counts[ABI_CONSTRUCTOR], 1, "Entry ABI constructor count");
        assertEq(counts[ABI_FALLBACK], 1, "Entry ABI fallback count");
        assertEq(counts[ABI_ERROR_BAD_CONFIG], 1, "Entry ABI BadConfig count");
        assertEq(counts[ABI_ERROR_BAD_ENCODING], 1, "Entry ABI BadEncoding count");
        assertEq(counts[ABI_ERROR_BAD_STATE], 1, "Entry ABI BadState count");
    }

    /// @dev Classifies the ABI entry at `path`: constructor, fallback, or one of the three expected errors. Any other
    /// type reverts.
    function _abiEntryCode(string memory artifact, string memory path) private view returns (uint256) {
        string memory entryType = vm.parseJsonString(artifact, string.concat(path, ".type"));
        bytes32 typeHash = keccak256(bytes(entryType));
        if (typeHash == keccak256("constructor")) return ABI_CONSTRUCTOR;
        if (typeHash == keccak256("fallback")) return ABI_FALLBACK;
        if (typeHash == keccak256("error")) return _abiErrorCode(artifact, path);
        revert(string.concat("Unexpected Entry ABI type ", entryType));
    }

    /// @dev Classifies the error entry at `path` and checks that it has an `inputs` key with no element. Any other
    /// error name reverts.
    function _abiErrorCode(string memory artifact, string memory path) private view returns (uint256 code) {
        string memory errorName = vm.parseJsonString(artifact, string.concat(path, ".name"));
        bytes32 nameHash = keccak256(bytes(errorName));
        if (nameHash == ABI_BAD_CONFIG) {
            code = ABI_ERROR_BAD_CONFIG;
        } else if (nameHash == ABI_BAD_ENCODING) {
            code = ABI_ERROR_BAD_ENCODING;
        } else if (nameHash == ABI_BAD_STATE) {
            code = ABI_ERROR_BAD_STATE;
        } else {
            revert(string.concat("Unexpected Entry ABI error ", errorName));
        }
        string memory inputsPath = string.concat(path, ".inputs");
        assertTrue(vm.keyExistsJson(artifact, inputsPath), "Entry ABI error inputs missing");
        assertFalse(vm.keyExistsJson(artifact, string.concat(inputsPath, "[0]")), "Entry ABI error has inputs");
    }

    // =========================================================================================================
    // No ERC-1820 access during a birth through Entry (spec 5.9, line 1384)
    // =========================================================================================================

    /// Spec 5.9, line 1384: births through Entry without tail, with value, and with a reception hook as tail never
    /// touch the ERC-1820 registry.
    function test_ERC1820_birthThroughEntry_noRegistryAccess() public {
        BBirth memory b1 = _birthAll4(1101);
        BBirth memory b2 = _birth3(1102);
        BBirth memory b3 = makeBirth(4, [uint8(4), 3, 2, 1], 1103);
        bytes memory hook =
            abi.encodeWithSelector(SEL_TOKENS_RECEIVED, CALLER, CALLER, b3.acct, uint256(1), bytes(""), bytes(""));
        startDiff();
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b1.c, b1.segment, ""));
        callOkValue(ENTRY_ADDR, VALUE, entryCalldata(b2.c, b2.segment, ""));
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b3.c, b3.segment, hook));
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoAccess(a, ERC1820_REGISTRY);
        _assertBorn(b1);
        _assertBorn(b2);
        _assertBorn(b3);
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev n = 4, one place per kind (1 P-256 raw, 2 WebAuthn, 3 secp256k1 raw, 4 secp256k1 EIP-712). Used where
    /// the property is about the kinds; a P-256 verification backend must be available (see the kit notes).
    function _birthAll4(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(4, [uint8(1), 2, 3, 4], seed);
    }

    /// @dev n = 3 with kinds 2, 4, 3.
    function _birthAll3(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(3, [uint8(2), 4, 3, 1], seed);
    }

    /// @dev n = 4 with secp256k1 kinds only (3, 4, 3, 4): the Entry properties that do not depend on the kinds do
    /// not depend on a P-256 backend either.
    function _birth4(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(4, [uint8(3), 4, 3, 4], seed);
    }

    /// @dev n = 3 with secp256k1 kinds only (4, 3, 4).
    function _birth3(uint256 seed) private pure returns (BBirth memory) {
        return makeBirth(3, [uint8(4), 3, 4, 1], seed);
    }

    /// @dev withCommitment(ANCHORED, c) (spec 5.4, line 1035; spec 5.8, line 1267).
    function _bornState(bytes32 c) private pure returns (uint256) {
        return ANCHORED | ROTATED | ((uint256(c) >> 64) << 64);
    }

    function _assertBorn(BBirth memory b) private view {
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "clone runtime");
        assertEq(stateOf(b.acct), _bornState(b.c), "STATE_SLOT after birth");
        assertEq(pqRootOf(b.acct), bytes32(0), "PQ_ROOT_SLOT after birth with m = 0");
    }

    function _assertAbsent(address acct) private view {
        assertEq(acct.code.length, 0, "account code present");
        assertEq(stateOf(acct), 0, "STATE_SLOT written");
        assertEq(pqRootOf(acct), bytes32(0), "PQ_ROOT_SLOT written");
    }

    /// @dev Exactly one Configured from the account with the birth opening (spec 5.8, line 1303; spec 7.10, line
    /// 2206: for n = 3 slotHashes[3] is 0).
    function _assertConfiguredOnce(Vm.Log[] memory logs, BBirth memory b) private pure {
        bytes32[4] memory sh;
        for (uint256 j = 0; j < b.h.n; j++) {
            sh[j] = b.h.slotHashes[j];
        }
        bytes memory want = abi.encode(b.h.n, sh, b.h.pqEpoch, b.h.keyIds, b.h.salt);
        uint256 found;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == b.acct && logs[i].topics.length > 0 && logs[i].topics[0] == CONFIGURED_TOPIC) {
                found++;
                assertEq(logs[i].topics.length, 1, "Configured: indexed fields");
                assertEq(logs[i].data, want, "Configured: data");
            }
        }
        assertEq(found, 1, "Configured count");
    }

    /// @dev Births with no tail: returns abi.encode(acct), born state, one Configured, the value credited by one CALL
    /// with empty data (value > 0) or none (value 0), no ERC-1820 access.
    function _birthNoTail(BBirth memory b, uint256 value) private {
        uint256 bal = b.acct.balance;
        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, value, entryCalldata(b.c, b.segment, ""));
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(ret, abi.encode(b.acct), "returndata");
        _assertBorn(b);
        _assertConfiguredOnce(logs, b);
        assertNoAccess(a, ERC1820_REGISTRY);
        assertEq(b.acct.balance, bal + value, "balance delta");
        (bool initFound,) = _findCall(a, ENTRY_ADDR, b.acct, initCalldata(b.segment), 0);
        assertTrue(initFound, "initialize CALL with value 0");
        uint256 creditCalls = value == 0 ? uint256(0) : uint256(1);
        assertEq(_countForward(a, b.acct, "", value), creditCalls, "credit CALL with empty data");
        assertEq(_callsFromEntry(a, b.acct), 1 + creditCalls, "CALLs from Entry to the account");
    }

    /// @dev State 0: absent account; 1: uninitialized clone; 2: ANCHORED through a real birth.
    function _stateFor(BBirth memory b, uint8 s) private returns (address) {
        if (s == 1) createClone(b.c);
        if (s == 2) bornAccount(b);
        return b.acct;
    }

    function _birthLenNotExact(BBirth memory b, uint8 s) private {
        _stateFor(b, s);
        uint256 len = b.segment.length;
        // Fill bytes: a short birthLen leaves them as accountCallData, a long one takes them into the segment.
        bytes memory filler = new bytes(64);
        uint256[8] memory lens =
            [len - 1, len + 1, len - 32, len + 32, len - 64, len + 64, HASH_OPENING_LEN_3, HASH_OPENING_LEN_4];
        for (uint256 k = 0; k < lens.length; k++) {
            if (lens[k] == len) continue;
            bytes memory data = abi.encodePacked(b.c, uint16(lens[k]), b.segment, filler);
            _expectFailsRaw(data, b.acct, errBadEncoding(), s == 0);
        }
        if (s == 0) _assertAbsent(b.acct);
        if (s == 1) assertEq(stateOf(b.acct), 0, "clone initialized");
    }

    /// @dev Entry(c, segment, tail) reverts with `err`; the four slots of `acct` and the balances are unchanged;
    /// with `noNick`, the state diff shows no call to Nick at all (the failure precedes the creation).
    function _expectEntryFails(
        bytes32 c,
        bytes memory segment,
        bytes memory tail,
        address acct,
        bytes memory err,
        bool noNick
    ) private {
        _expectFailsRaw(entryCalldata(c, segment, tail), acct, err, noNick);
    }

    function _expectFailsRaw(bytes memory data, address acct, bytes memory err, bool noNick) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 codeLen = acct.code.length;
        uint256 acctBalance = acct.balance;
        startDiff();
        expectRevertExactKeepsBalances(ENTRY_ADDR, VALUE, data, err);
        Vm.AccountAccess[] memory a = stopDiff();
        assertSlotsUnchanged(acct, before);
        assertEq(acct.code.length, codeLen, "account code changed");
        assertEq(acct.balance, acctBalance, "account balance changed");
        if (noNick) assertEq(countCalls(a, ENTRY_ADDR, NICK, VmSafe.AccountAccessKind.Call), 0, "Nick called");
    }

    /// @dev Birth `b` must fail with `err` bubbled from initialize; s = 0 absent account (the clone created in the
    /// same transaction is undone), s = 1 uninitialized clone (stays at state 0).
    function _expectBirthFails(BBirth memory b, uint8 s, bytes memory err) private {
        if (s == 1) createClone(b.c);
        vm.recordLogs();
        _expectEntryFails(b.c, b.segment, "", b.acct, err, false);
        assertNoLogs(vm.getRecordedLogs());
        if (s == 0) _assertAbsent(b.acct);
        else assertEq(stateOf(b.acct), 0, "clone initialized");
    }

    /// @dev After mutating b.h: recompute c, the account and the segment (CREATE2 of the target isolates form from
    /// binding, birth segment); the proofs are left as they are.
    function _rebind(BBirth memory b) private pure {
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        b.segment = rebuildSegment(b);
    }

    /// @dev Every proof signed on the next index: grammar and H.c unchanged, every signature invalid.
    function _breakAllSignatures(BBirth memory b) private pure {
        for (uint8 j = 0; j < b.n; j++) {
            BKey memory k = b.keys[j];
            uint8 other = (j + 1) % b.n;
            b.proofs[j] = curveProof(k, signCurve(k, b.acct, birthDigest(b.c, other, slotHashOf(k))));
        }
        b.segment = rebuildSegment(b);
    }

    /// @dev A birth from explicit keys (duplicates allowed), with valid proofs.
    function _birthWithKeys(uint8 n, BKey[4] memory keys) private pure returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        EHashOpening memory h;
        h.n = n;
        for (uint256 j = 0; j < n; j++) {
            h.slotHashes[j] = slotHashOf(keys[j]);
        }
        b.h = h;
        b.c = commitmentOf(h);
        b.acct = cloneAddress(b.c);
        for (uint8 j = 0; j < n; j++) {
            b.proofs[j] = curveProof(keys[j], signCurve(keys[j], b.acct, birthDigest(b.c, j, slotHashOf(keys[j]))));
        }
        b.segment = rebuildSegment(b);
    }

    /// @dev Non-reverted CALLs (any data, any value) from Entry to `acct`.
    function _callsFromEntry(Vm.AccountAccess[] memory a, address acct) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (
                a[i].kind == VmSafe.AccountAccessKind.Call && a[i].accessor == ENTRY_ADDR && a[i].account == acct
                    && !a[i].reverted
            ) n++;
        }
    }

    /// @dev Non-reverted CALLs from Entry to `acct` with exactly `data` and `value`.
    function _countForward(Vm.AccountAccess[] memory a, address acct, bytes memory data, uint256 value)
        private
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (_isCall(a[i], ENTRY_ADDR, acct, data, value) && !a[i].reverted) n++;
        }
    }

    /// @dev The first CALL (reverted or not) from `from` to `to` with exactly `data` and `value`.
    function _findCall(Vm.AccountAccess[] memory a, address from, address to, bytes memory data, uint256 value)
        private
        pure
        returns (bool found, uint256 at)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (_isCall(a[i], from, to, data, value)) return (true, i);
        }
    }

    function _isCall(Vm.AccountAccess memory x, address from, address to, bytes memory data, uint256 value)
        private
        pure
        returns (bool)
    {
        return x.kind == VmSafe.AccountAccessKind.Call && x.accessor == from && x.account == to && x.value == value
            && keccak256(x.data) == keccak256(data);
    }

    /// @dev Every selector the packed entry might be confused with: knownSelectors() of the base, that is the compact
    /// selectors, the 13 ABI functions of the account (ERC-165, ERC-721/1155 hooks, ERC-777 tokensReceived, ERC-1271,
    /// ERC-4337 validateUserOp, the views and decodeValidation), the ERC-1155 receiver id and createSender.
    function _packedSelectors() private pure returns (bytes4[] memory) {
        return knownSelectors();
    }

    function _isPackedKnown(bytes4 sel) private pure returns (bool) {
        return isKnown(sel);
    }

    /// @dev A c whose first 4 bytes are `sel` and whose other 28 bytes depend on `k`.
    function _withSelector(bytes4 sel, uint256 k) private pure returns (bytes32) {
        bytes32 low = keccak256(abi.encode("glaux.test.entry.packed", k)) & bytes32(uint256(type(uint224).max));
        return bytes32(sel) | low;
    }

    function _bytesOf(uint256 len, uint256 seed) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
    }
}
